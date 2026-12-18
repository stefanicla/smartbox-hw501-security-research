# Device overview — SmartBox HW501

This document describes what the SmartBox HW501 is, where the analyzed firmware came from, what hardware it runs on, and what was and was not tested. It is the entry point for the other two documents:

- [architecture.md](architecture.md) — boot chain, partitions, services and trust boundaries.
- [firmware-analysis.md](firmware-analysis.md) — binary, component, key-material and CVE analysis.

All statements below are derived from the audit evidence described in [Provenance](#2-provenance) and from the public finding records in [`../data/findings.csv`](../data/findings.csv). Findings use the public IDs `SBX-2026-01` … `SBX-2026-12`; the original internal `F*` and `E*` identifiers are preserved in the finding and evidence tables.

## 1. Identification and white-label caveat

The unit is a **wireless CarPlay / Android Auto adapter**: a small aftermarket dongle that converts a wired CarPlay or Android Auto connection into a wireless one. The tested unit advertises itself over Wi-Fi and Bluetooth as `smartBox-32B0` and reports hardware type `501`, app version `20250630126`, system version `20250909`, and device name `smartBox-32B0`.

**White-label caveat.** No single manufacturer brand is established. The firmware identifies itself through several unrelated strings: the access-point and Bluetooth name `smartBox`, the build user and vendor build ID `masnuo`, the source tree `CarLifeProxy_Linux`, the BT stack label `ZA_NAS_BT01`, the Bluetooth cache path `feasycom`, and the chip vendor Allwinner. These are firmware artifacts, not proof of the brand on the retail box. Hardware and software identity in this document are therefore **inferred from firmware and runtime evidence**, not from a vendor datasheet or regulatory filing. The firmware contains support strings for more than one radio variant, so different retail units sold as "HW501" or "smartBox" may use different radios or firmware builds. Treat the model name as a family label, not a unique SKU, and verify the loaded modules and version strings before generalizing.

| Identifier | Value | Basis |
|---|---|---|
| Product family | SmartBox HW501 wireless CarPlay/Android Auto adapter | Firmware UI and reported `hwtype: 501` |
| Test-unit AP / BT name | `smartBox-32B0` | Runtime AP/BT advertisement |
| Hardware type | `501` | `/getboxinfos` response |
| SoC | Allwinner V821, RISC-V 32-bit (RV32, RVC, double-float), AndesV5 | Kernel image and `uname` |
| Kernel hardware string | `sun300iw1p1` | Kernel build and runtime dmesg |
| Application firmware | OTA v126, version `20250630126` | OTA package and `/getboxinfos` |
| System version string | `20250909` | `/getboxinfos` |
| Bluetooth application version | `20240910` | `/getboxinfos` |
| Bluetooth stack | `ZA_NAS_BT01 V2.7.2 20250611` | `blueware` strings and runtime log |
| Rootfs vendor build | `tina.masnuo.20250829.041049` | `/etc/openwrt_release` |
| Rootfs distribution | OpenWrt 21.02-SNAPSHOT / Tina Linux 5.0, target `v821-ipc_t/generic` | `/etc/openwrt_release` |
| C library | glibc 2.35 (not musl) | Rootfs ELF inspection |
| Toolchain | GCC 10.4.0, vendor tag `2024-02-02_nds32le-linux-glibc-v5d-bbc31ec98` | ELF `.comment` sections |

## 2. Provenance

### 2.1 Application firmware

The application firmware was obtained from the vendor's **public OTA `appdatas` API** on `http://43.138.184.52/`, the same plain-HTTP update service the device UI uses. The download was performed in 118 chunks. The resulting `app.img` is a Squashfs 4.0 image compressed with XZ, 3,829,760 bytes, containing 51 inodes. Its MD5 was verified against the vendor-supplied `appmd5sum.txt`:

- `app.img` MD5: `bafcba755def9f1d0220cb0005366fdd` — **verified**.
- `app.img` SHA-256: `bcd3f13707d3191a45622ee6eb2e160746938b58370aab5693b01fcf0818be1b`.

The OTA channel delivers **only the `app` partition**. It does not contain the rootfs, kernel or bootloader. Those were recovered later from the tested unit by read-only `dd` dumps over the local network, after a command-injection issue in the local web server was confirmed and used for read-only recon. The dumps matched the hashes of the retained originals. This distinction matters: the app image is vendor-published; the rootfs/kernel/U-Boot evidence is device-derived.

### 2.2 Integrity model of the acquisition

- The OTA chunk sequence and final image were hashed locally.
- The MD5 check was against the vendor's own manifest, so it confirms transport integrity relative to the vendor, **not** authenticity or a signature.
- The update mechanism itself has no signature check; see [SBX-2026-02](../data/findings.csv) and [firmware-analysis.md](firmware-analysis.md#5-updateserver).
- Device dumps (rootfs, boot, rootfs_data, UDISK, private, U-Boot, env) were compared byte-for-byte against retained originals by SHA-256.

## 3. Hardware

### 3.1 Platform

| Property | Value | Evidence |
|---|---|---|
| SoC | Allwinner V821 | Kernel platform string `sun300iw1p1`, Allwinner source paths |
| CPU architecture | RISC-V 32-bit, RV32 with compressed (RVC) and double-float extensions; AndesV5 vendor extensions | Kernel and ELF `Machine: RISC-V` |
| MMU | `riscv,sv32` | Kernel |
| Boot flash | SPI NOR, `py25q128ha`, 16 MiB (128 Mbit) | Kernel `sunxi_spif` probe and runtime `/proc/mtd` |
| Partitions | 9 MTD partitions, `mtd0` … `mtd8` | Runtime `/proc/mtd` |
| RAM | Not established from the available evidence | — |

### 3.2 Radios

| Interface | Detail | Confidence |
|---|---|---|
| Wi-Fi | Realtek RTL8733BS SDIO driver (`8733bs.ko`, `v5.14.1-46-gc99202c57.20220113`, rebuilt 2025-08-28); AP mode on 5 GHz channel 36, `192.168.5.1/24` | Confirmed driver load and AP operation; exact RF SKU not established |
| Bluetooth | Module type `BW2231`; host stack `blueware` over UART `/dev/ttyS1` at 1,500,000 baud; HCI/FW log strings identify a Realtek controller | Confirmed configuration and runtime logs; controller part number not independently established |
| Other radio paths | `CPAAProxyEx` also contains module names for AIC8800 and SSV6x5x variants | Present as strings only; those drivers were not found in the extracted tree |

The firmware therefore supports more than one radio SKU. The tested unit used RTL8733BS for Wi-Fi. Do not generalize the radio findings to every HW501-family unit without checking the loaded module.

### 3.3 Physical interfaces

| Interface | Use | Status |
|---|---|---|
| USB device port | Gadget roles for CarPlay/Android Auto and ADB; ADB gadget IDs `0x18d1:0x4ee1` | Confirmed at runtime |
| USB host role | Switchable host/device scripts are present (`switch_host.sh`, `switch_device.sh`) | Confirmed strings; host-mode use not tested |
| Wi-Fi AP | Configuration/management AP and wireless CarPlay/AA transport | Confirmed |
| Bluetooth | Pairing, iAP2/AAP/HFP and related profiles | Confirmed |
| UART0 | `ttyS0` at MMIO `0x42500000`; `earlyprintk` active | Confirmed in kernel config/dmesg; physical access not tested |
| UART1 | `ttyS1` at MMIO `0x42500400`; Bluetooth transport | Confirmed |
| SPI NOR | 16 MiB boot/settings flash | Confirmed |
| RGB LED | Reported as present (`rgbled: 1`) | Confirmed by API response; behavior not analyzed |
| Buttons | Not established | — |

### 3.4 Partition map

Sizes are as printed by `/proc/mtd` (1 KiB = 1024 bytes). The kernel command line's `partitions=` list starts at `mtd1`; `mtd0` is separate. The device has **9** MTD partitions, not 8.

| MTD | Size | Name | Use |
|---|---|---|---|
| `mtd0` | 0x50000 (320 KiB) | `uboot` | Bootloader and Allwinner eGON.BT0 |
| `mtd1` | 0x10000 (64 KiB) | `env` | U-Boot environment |
| `mtd2` | 0x10000 (64 KiB) | `env-redund` | Redundant U-Boot environment (byte-identical to `env` on the tested unit) |
| `mtd3` | 0x400000 (4 MiB) | `boot` | Kernel, stored as an Android boot image |
| `mtd4` | 0x10000 (64 KiB) | `private` | Opaque 32-byte value followed by `0xFF` filler |
| `mtd5` | 0x500000 (5 MiB) | `rootfs` | Squashfs root filesystem (`/rom`) |
| `mtd6` | 0x80000 (512 KiB) | `rootfs_data` | JFFS2 overlay upper layer |
| `mtd7` | 0x500000 (5 MiB) | `app` | Squashfs application partition (`/mnt/app`) |
| `mtd8` | 0x100000 (1 MiB) | `UDISK` | JFFS2 settings, keychain, Bluetooth cache and logs |

There is no `app_sub` (A/B app slot), no `sec_storage` and no `extend` partition on the tested unit.

## 4. Firmware versions

| Component | Version / identifier | Notes |
|---|---|---|
| Application OTA | v126, `20250630126` | `app.img`, Squashfs 4.0 XZ, 3,829,760 B, 51 inodes |
| System version string | `20250909` | Reported by `/getboxinfos`; not the rootfs build date |
| Rootfs vendor build | `tina.masnuo.20250829.041049` | Built 2025-08-29 |
| Rootfs distribution | OpenWrt 21.02-SNAPSHOT / Tina Linux 5.0 | Target `v821-ipc_t/generic` |
| Kernel | Linux 5.4.220 PREEMPT, built 2025-09-09 13:09:33 CST | Builder `masnuo@masnuo-masterserver`, GCC 10.4.0 |
| Bluetooth application | `20240910` | Reported by `/getboxinfos` |
| Bluetooth stack | `ZA_NAS_BT01 V2.7.2 20250611` | Vendor BTstack fork |
| mDNS responder | Apple mDNSResponder Engineering Build, 2025-04-06 | No numeric version embedded |
| Bootloader | Allwinner eGON.BT0 plus U-Boot | U-Boot userland tools report 2021.01; secure boot not observed |

**Date nuance.** The rootfs build ID is 2025-08-29; the kernel and bootloader clock are 2025-09-09; `rc.final` forces the system clock to `2025-09-09 13:12:32` on every boot. The `20250909` system string is therefore a software/clock marker, not evidence that the rootfs was built on that date. See [architecture.md](architecture.md#7-corrections-to-stale-or-ambiguous-claims).

## 5. Firmware artifacts and public hashes

These are the hashes published with the analysis. Abbreviated values are shown exactly as published; full values are reproduced where available. Hashes identify artifacts; they do not assert trustworthiness.

| Artifact | Size (B) | SHA-256 |
|---|---:|---|
| `app.img` (OTA v126) | 3,829,760 | `bcd3f13707d3191a45622ee6eb2e160746938b58370aab5693b01fcf0818be1b` |
| `boot.bin` (`mtd3`) | 4,194,304 | `e60c76ed55da82fccaa0fa62540cf8112be0498f7505e143e7cf506734a731e6` |
| `rootfs.bin` (`mtd5`) | 5,242,880 | `b1e3ecb237194d8bf3d6c0cb0192819f32cbc102df4d64150728fe06cb6690da` |
| `rootfs_data.bin` (`mtd6`) | 524,288 | `6ba1a1c28d6a6d1a757ce2736a60baa1c499a3b08e5af8690ef5cf7196e7076a` |
| `udisk.bin` (`mtd8`) | 1,048,576 | `9f8e82d73359c9368a63bf647717ce4c84ed95bc046d2e79de24cdc16c9dbc34` |
| `private.bin` (`mtd4`) | 65,536 | `7540fb8ca27127f312e4ea5b74fc16c72984c7a620ddb1d28b5737fda0b12aa6` |
| `uboot.bin` (`mtd0`) | 327,680 | `868db6897f50c4df4ad3cfdae6c894d33968f03c236bdc0d4890371645f0730e` |
| `env.bin` / `env_redund.bin` | 65,536 each | `6812d47981f8dfa3502809f39bcb4d3b8f4dec39de1dc3b28a949029f7f9a154` (identical) |
| `vmlinux` (decompressed kernel) | 5,698,716 | `352ab45ce60a622a78a317b02709bf0deecfe0b28ed7db0f1d695dc4ffcc9e36` |
| `kernel-config` (IKCONFIG) | 104,134 | `3f0f791c9cb08e9835867517a1ceaf6bb7cf7874ec85b3f77292f81e0eef416e` |
| `bin/UpdateServer` | 187,388 | `aab1adf14b6439b47c337be5e6a0f6513cf4ea81fb63c36a8c5355516232009f` |
| `bin/CPAAProxyEx` | 2,393,408 | `7e08f9cb79ebfcb90d191ad800da061b63b712a61dc4367532bfee06a0905b86` |
| `bin/blueware` | 868,316 | `29d17524c12ed50c947a7ccec2eff782a50d1c9a643f5ec16bf1d4fcc71e60cd` |
| `bin/mdnsd` | 284,704 | `121d56f11372f5cba2bf3399086e0c841878355c1618bea87907f1746c38db3e` |
| `lib/libMSNUtils.so` | 1,523,212 | `d267e83b49af36344943bed8589a6c7360c2f2c721b00a182514dfe8936201bc` |
| `lib/libAirPlay.so` | — | `b52a1467426c6e14c30637539e81fbc330b42e4a536ca924593a889d59d1288d` |
| `lib/libiAP2Link.so` | — | `2fceb2eb5c4897d2f02458a9016ee08dc439abfc5c8a9625ac5e512676ada196` |
| `bin/adbd` | 59,812 | `dd0a83c0e30b8c32f3fc23d5bb47f91767867a6aa25d978f0491bb8cddd8a9c5` |
| `Keychains/default.keychain` | 633 | `c29a9c363f908ab3486ecb5b9b82beb55a243ffb4f8b144ce4787253f1f96fb7` |
| `logs/app.log` | 283,118 | `2640e693…f289` (abbreviated) |

The `vmlinux` file is a decompressed raw RISC-V `Image`, not an ELF object; the name is a convenience. The kernel inside `boot.bin` is 3,457,864 bytes before decompression and 5,698,716 bytes after.

## 6. What the device does

At a functional level, the adapter:

1. **Presents a Bluetooth identity** and pairs with a phone. The BT stack supports iAP2, Android Auto accessory protocol (AAP), HFP and related profiles. The configuration observed at runtime enables iAP2, AAP and HiCar; A2DP is disabled.
2. **Presents a Wi-Fi access point** (`smartBox-32B0`, 5 GHz, `192.168.5.1/24`, WPA2-PSK) and hands out DHCP leases in `192.168.5.100–200`.
3. **Bridges the phone to the vehicle head unit.** For CarPlay it uses the Apple iAP2/AirPlay stack; for Android Auto it uses USB AOA and the Google accessory protocol. The vehicle side is a wired USB connection.
4. **Serves a local web UI and HTTP API** on port 80 through `UpdateServer` (SHTTPD 1.42). The UI exposes device information, settings, firmware update and log collection.
5. **Advertises discovery records** over mDNS/Bonjour (`_carplay-ctrl._tcp`, `_airplay._tcp`) and browses related service types.
6. **Supports firmware update over the local API**, using base64 chunks pushed by the browser and a tar archive assembled on the device.
7. **Supports USB ADB and USB host/device role switching**, including an Android ADB gadget.

The product is therefore a small networked computer between the phone and the car, with a management plane on the same Wi-Fi AP that carries the wireless CarPlay/Android Auto traffic.

## 7. Tested unit and scope

### 7.1 Tested unit

One physical unit, owned by the tester and tested with authorization on 2026-11-28 in a local laboratory environment. The unit was already activated (`license status:1`) and was not modified persistently. Dynamic work was limited to:

- benign command-injection proof-of-concept markers in volatile `/tmp` files, removed afterwards;
- read-only `dd` dumps of the rootfs, boot, rootfs_data, UDISK and private partitions;
- read-only U-Boot environment and `mtd0`/`mtd1`/`mtd2` dumps;
- passive Wi-Fi traffic capture for 240 seconds and across a reboot;
- ADB enumeration attempts that did not establish a host connection.

No firmware was flashed, no settings were changed, and no data was uploaded to the vendor. Host network state, firewall rules, routes and processes were restored after each test.

### 7.2 In scope

- Firmware acquisition, extraction and integrity checking.
- Static analysis of the app partition, rootfs, kernel, bootloader and UDISK.
- Local attack surface: HTTP API, Wi-Fi AP, Bluetooth, mDNS, ADB, USB.
- Authentication, authorization, update authenticity, secret storage, persistence.
- Component versions and CVE applicability.
- Limited dynamic validation on an isolated AP.

### 7.3 Out of scope or not established

- Internet-facing exposure. No port forwarding or NAT exposure was found; the HTTP listeners are bound on the device and reachable over the local AP.
- Full firmware flash. The unsigned-update path is statically clear but was **not** executed end to end.
- ADB host access. The daemon runs as root and authentication is disabled by default in the binary, but the USB gadget did not enumerate as `18d1:4ee1` within 60 seconds and TCP port 5037 was closed at runtime.
- Activation of a genuinely unlicensed unit. The tested unit was already licensed, so the activation flow was not exercised.
- Vehicle-side protocol fuzzing, radio fuzzing, and physical fault injection.
- Decoding the `private` partition or any secure element.
- Vendor server ownership, retention and real-path interceptability.

## 8. System context

The diagram shows the main data paths. **Solid arrows are observed or directly evidenced; dashed arrows are inferred, conditional, or not demonstrated.** Trust boundaries are marked on the crossing edges. The diagram is intentionally protocol-neutral: it does not imply that every path is active at the same time.

```mermaid
flowchart LR
  subgraph PhoneZone["Phone / user zone"]
    Phone["Phone<br/>CarPlay or Android Auto"]
    Mgmt["Local management client<br/>browser on phone or PC"]
  end

  subgraph LinkZone["Wireless links"]
    BT["Bluetooth link<br/>pairing, iAP2, AAP, HFP"]
    WLAN["Wi-Fi link<br/>AP 192.168.5.1/24, WPA2-PSK"]
  end

  subgraph DeviceZone["Adapter (device under test)"]
    Adapter["SmartBox HW501<br/>Allwinner V821, Linux 5.4.220"]
    API["UpdateServer<br/>HTTP :80"]
    BTStack["blueware<br/>BT stack"]
    AirPlay["CPAAProxyEx<br/>CarPlay / AA / AirPlay"]
  end

  subgraph VehicleZone["Vehicle zone"]
    HU["Vehicle head unit<br/>wired CarPlay / Android Auto"]
  end

  subgraph USBZone["USB host zone"]
    Host["PC host<br/>ADB / USB"]
  end

  subgraph VendorZone["Vendor infrastructure"]
    OTA["OTA and version service<br/>43.138.184.52"]
    Act["Activation service<br/>124.222.149.224"]
    BTAuth["BT auth service<br/>49.234.37.233:8000"]
  end

  Phone -->|"BT pairing / iAP2 / AAP<br/>trust boundary: unauthenticated peers"| BT
  Phone -->|"wireless CarPlay / AA<br/>trust boundary: WPA2-PSK"| WLAN
  BT --> Adapter
  WLAN --> Adapter
  Mgmt -->|"HTTP :80, no auth<br/>trust boundary: local network"| API
  Adapter -->|"USB wired link<br/>trust boundary: vehicle"| HU
  Adapter -->|"USB gadget: ADB / AOA<br/>trust boundary: USB host"| Host
  Host -.->|"ADB access not established"| Adapter
  API -.->|"plain HTTP, no TLS<br/>not observed"| OTA
  Adapter -.->|"activation JSON, plain HTTP<br/>not observed"| Act
  BTStack -.->|"auth JSON, plain HTTP<br/>send not demonstrated"| BTAuth
  API --- AirPlay
  BTStack --- AirPlay
```

Reading the diagram:

- The phone reaches the adapter over Bluetooth and Wi-Fi. The Wi-Fi AP is protected only by a product-wide default WPA2 passphrase, and the HTTP API behind it has no authentication of its own.
- The adapter reaches the vehicle over USB. The vehicle-side protocol was not the focus of this audit.
- The adapter can present an ADB gadget to a USB host. The daemon is present and runs as root, but host access was not established in testing.
- The three vendor services are drawn dashed because they were identified statically. The OTA and log-upload paths are browser-driven; the activation path is device-initiated but was not observed because the unit was already licensed. No autonomous external traffic was observed in the two capture windows.

## 9. Photographs

![SmartBox HW501 adapter, front view](../assets/images/device-front.jpg)

*The tested adapter: black USB-A housing. Photograph by the researcher, 2026-12-06.*

![Retail packaging, front](../assets/images/retail-packaging.jpg)

*Retail packaging front as received.*

![Packaging label](../assets/images/packaging-label.jpg)

*Packaging label as received. The label describes a generic "NEW Mini 2in1"
wireless adapter (code `RM-KPL564-B`) and does not name `HW501`. Barcode, item
and serial numbers, and contact email addresses are blurred. The label was not
verified against the firmware build and does not establish the firmware's
manufacturer.*

No rear-label, port-detail, or PCB photograph was supplied; none is fabricated.
The original camera files are kept outside the repository. See
[`assets/images/README.md`](../assets/images/README.md) for processing notes.

## 10. Accuracy notes

The following points are easy to overstate and are deliberately constrained here:

- The confirmed command injection is **local/adjacent**, not Internet-exposed. An attacker must first associate with the AP using the product-wide default passphrase.
- No phone compromise was demonstrated. The exposed material is stored on the adapter (phone name/MAC, BT link key, AirPlay receiver identity); impersonation and MITM are inferred from that material, not observed.
- No autonomous telemetry was observed in a 240-second idle capture or across a reboot. The unit was already licensed, so activation was never exercised. This is a negative result for two windows, not proof of absence.
- Firmware replacement is statically supported but the final flash step was **not** executed.
- ADB root access was **not** established. The daemon runs as root and authentication is disabled by default in the binary, but the gadget did not enumerate and port 5037 was closed.
- `private.bin` is not confirmed to be encrypted. It is 32 high-entropy bytes followed by `0xFF` filler, with no header, IV or tag; it could be a key, seed, digest or ciphertext.
- mDNS TXT **keys** are present, but their values were not observed. Say "may expose", not "leaks the serial number".
- The root password hash was not cracked and is not reproduced. The console path does not use it.
- The three 16-byte Bluetooth values plus the separate `SMER`/`SMIR` values are distinct items; do not describe the cache as "three keys" without that qualifier.
