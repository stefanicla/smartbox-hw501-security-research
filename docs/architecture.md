# Architecture — SmartBox HW501

This document describes how the adapter boots, how its storage is laid out, which processes expose which interfaces, and where the trust boundaries sit. It is based on the same evidence as [device-overview.md](device-overview.md) and expands the firmware-level detail in [firmware-analysis.md](firmware-analysis.md).

The adapter is not a conventional OpenWrt `preinit`/`procd` system. It uses a custom first-stage `/init` shell script, a BusyBox `init` as PID 1, and a small set of vendor scripts. Most application services are started by the main daemon `CPAAProxyEx`, not by the rootfs init scripts.

## 1. Boot chain

### 1.1 Stages

| Stage | Artifact | What it does | Evidence status |
|---|---|---|---|
| 1 | Allwinner eGON.BT0 in `mtd0` | First-stage boot ROM payload; loads U-Boot | Statically confirmed from the `mtd0` dump and strings |
| 2 | U-Boot in `mtd0`, environment in `mtd1`/`mtd2` | Reads `boot_partition` and boots the kernel from `mtd3`; environment has `boot_normal`, `boot_recovery`, `boot_fastboot`, `bootdelay=0`, `selinux=0`; no `verify` or `secure` variable observed | Statically confirmed via `fw_printenv` and dump |
| 3 | Linux 5.4.220 in `mtd3` | Android boot image containing a single LZ4-framed RISC-V `Image`; no initramfs; `init=/init`; root is Squashfs on `/dev/mtdblock5` | Statically confirmed; kernel fully decompressed and IKCONFIG read |
| 4 | `/init` shell script | Mounts `/proc`, `/tmp`, `/sys`, `/dev`, `/dev/pts`; rebuilds `/dev/by-name` from the kernel `partitions=` list; mounts the `rootfs_data` JFFS2 overlay and the `app` Squashfs; `pivot_root` | Confirmed from script and runtime mounts |
| 5 | BusyBox `init` (PID 1) | Reads `/etc/inittab`; remounts `/` read-write; `mount -a`; sets hostname; runs `rcS`; respawns a root shell on `/dev/console` | Confirmed from scripts; console reachability uncertain |
| 6 | `/etc/init.d/rcS` | Runs `rc_init`, `rc_mount` (mounts UDISK at `/mnt/UDISK`), `rc_final`; `rc_load_modules` and `rc_load_script` are commented out; `rc_ota` is commented out | Confirmed |
| 7 | `/etc/init.d/rc.final` | Exports environment; forces the clock; `insmod /etc/awbase.ko`; starts `CPAAProxyEx &`, `/etc/startap.sh &`, `/etc/checkapp.sh CPAAProxyEx &` | Confirmed |
| 8 | `/etc/startap.sh` | Loads `8733bs.ko`; brings up `wlan0` at `192.168.5.1/24`; starts `udhcpd`; starts `mdnsd` | Confirmed |
| 9 | `CPAAProxyEx` | Main application daemon: CarPlay, Android Auto, AirPlay, UI, discovery, process launching; starts `hostapd`, `udhcpd`, `mdnsd`, `blueware`, the USB role switches and `adbd` | Confirmed by strings and runtime logs/listeners |
| 10 | `/etc/checkapp.sh` | One-shot 5-second check; if `CPAAProxyEx` is absent, starts a recovery AP and `/sbin/UpdateServer` | Confirmed |

### 1.2 Diagram

Solid arrows are directly evidenced by scripts, dumps or runtime observations. The dashed arrow is conditional.

```mermaid
flowchart TB
  ROM["Boot ROM / eGON.BT0<br/>mtd0"] --> UBOOT["U-Boot<br/>mtd0 + env mtd1/mtd2"]
  UBOOT --> KERNEL["Linux 5.4.220<br/>mtd3 boot image"]
  KERNEL --> INIT["/init shell script<br/>Squashfs root mtd5"]
  INIT --> OVERLAY["rootfs_data JFFS2 overlay<br/>mtd6, /overlay"]
  INIT --> APPFS["app Squashfs<br/>mtd7, /mnt/app"]
  INIT --> BB["BusyBox init, PID 1<br/>/etc/inittab"]
  BB --> RCS["/etc/init.d/rcS"]
  RCS --> RCF["/etc/init.d/rc.final"]
  RCF --> APP["CPAAProxyEx"]
  RCF --> STARTAP["/etc/startap.sh"]
  RCF --> CHECK["/etc/checkapp.sh<br/>one-shot 5 s"]
  STARTAP --> WIFI["hostapd + udhcpd + mdnsd"]
  APP --> WIFI
  APP --> BT["blueware"]
  APP --> US["UpdateServer<br/>HTTP :80"]
  APP --> USB["USB role switches<br/>adbd / AOA"]
  CHECK -.->|"only if app absent at 5 s"| REC["recovery hostapd<br/>+ UpdateServer"]
```

### 1.3 What the boot scripts persist and what they can destroy

- `/init` reads `parts_clean` from the U-Boot environment with `fw_printenv -n parts_clean`. If non-empty, it zeroes up to 4 MiB of each listed block device or discards listed UBI volumes, then clears the variable.
- `mount_overlay rootfs_data` mounts `/dev/by-name/rootfs_data` at `/overlay`, then builds an overlayfs root with `upperdir=/overlay/upper` and `workdir=/overlay/workdir`.
- If the `rootfs_data` mount fails, `/init` formats it as JFFS2, UBIFS or ext4 and mounts it empty, losing persisted overlay changes. The separate `mount_etc` copy path is disabled on this image (`MOUNT_ETC=0`).
- `mount_app` uses `/dev/by-name/app_sub` to decide A/B mode. On the tested unit only `app` exists, so the single-slot path is used.
- If `boot_partition` (U-Boot environment) is `recovery`, `/init` copies Wi-Fi configuration from overlay upper layers into `/etc/wifi`.
- `rcS` formats and mounts UDISK if the JFFS2 mount fails.

## 2. Partition and filesystem layout

| MTD | Size | Name | Runtime mount | Filesystem / role |
|---|---|---|---|---|
| `mtd0` | 320 KiB | `uboot` | not mounted | Raw bootloader (eGON.BT0 + U-Boot) |
| `mtd1` | 64 KiB | `env` | not mounted | U-Boot environment |
| `mtd2` | 64 KiB | `env-redund` | not mounted | Redundant U-Boot environment |
| `mtd3` | 4 MiB | `boot` | not mounted | Android boot image containing the kernel |
| `mtd4` | 64 KiB | `private` | not mounted | Opaque 32-byte value + `0xFF` filler |
| `mtd5` | 5 MiB | `rootfs` | `/rom` read-only, then overlay `/` | Squashfs root filesystem |
| `mtd6` | 512 KiB | `rootfs_data` | `/overlay` read-write | JFFS2 overlay upper/work |
| `mtd7` | 5 MiB | `app` | `/mnt/app` read-only | Squashfs application partition |
| `mtd8` | 1 MiB | `UDISK` | `/mnt/UDISK` read-write | JFFS2 settings, keychain, BT cache, logs |

Runtime mount evidence shows the overlay root as `overlayfs:/overlay`, with lowerdir `/`, upperdir `/overlay/upper`, and workdir `/overlay/workdir`. The app partition is mounted read-only. UDISK is mounted read-write with no integrity layer.

There is no `app_sub`, `sec_storage` or `extend` partition on the tested unit, so the A/B app-slot logic and the optional `/data/tee` and `/usr` mounts are inactive.

## 3. Process and service model

### 3.1 Services

| Process | Binary | Started by | Listener / device | Privilege | Status |
|---|---|---|---|---|---|
| `CPAAProxyEx` | `/mnt/app/bin/CPAAProxyEx` | `rc.final` | TCP `0.0.0.0:<dynamic>` and `:::<dynamic>` (39801 in the 2026-11-28 audit; 34509 in the 2026-12-06 validation) | Root (`ps` shows root; credentials not read directly) | Listener confirmed |
| `UpdateServer` | `/mnt/app/bin/UpdateServer` (normal), `/sbin/UpdateServer` (recovery) | `CPAAProxyEx` or `checkapp.sh` | HTTP `0.0.0.0:80` | Root; the `getlogs` child returned `Uid/Gid 0` and full capability sets | Confirmed |
| `blueware` | `/mnt/app/bin/blueware` | `CPAAProxyEx` | UART `/dev/ttyS1`; no TCP listener | Root | Confirmed by boot logs |
| `mdnsd` | `/mnt/app/bin/mdnsd` | `/etc/startap.sh` and `CPAAProxyEx` | UDP 5353; control socket `127.0.0.1:5354` | Root | Listener confirmed |
| `adbd` | `/bin/adbd` | `CPAAProxyEx` → `/etc/switch_android_normal.sh` → `/etc/setusbfunc.sh` | FunctionFS `/dev/usb-ffs/adb`; static smartsocket bind `0.0.0.0:5037` | Root when started (PID 226 in the 2026-11-28 USB boot; PID 427 in the 2026-12-06 direct-USB switch; not running in the power-adapter boot) | Process confirmed; UDC `not attached`, host access **not** established |
| `hostapd` | `/usr/sbin/hostapd` | `CPAAProxyEx` (normal) or `checkapp.sh` (recovery) | 802.11 AP | Root | Confirmed by AP operation and logs |
| `udhcpd` | `/usr/sbin/udhcpd` or app copy | `/etc/startap.sh` and `CPAAProxyEx` | UDP 67, leases `192.168.5.100–200` | Root | Confirmed by DHCP operation |
| `wpa_supplicant` | `/usr/sbin/wpa_supplicant` | `CPAAProxyEx` | Station/P2P | Root | Inferred from strings; boot-time process not captured |

Notes:

- **`UpdateServer` is not a single-purpose updater.** It serves the configuration UI and all ten API handlers. The same binary is used in normal operation and in recovery. Its effective privilege is confirmed for the `getlogs` path, because the child process returned `Uid: 0` and `Gid: 0`.
- **`CPAAProxyEx` is the service manager in practice.** It starts `hostapd`, `udhcpd`, `mdnsd`, `blueware` and the USB mode switches. The rootfs init scripts start only `CPAAProxyEx`, `startap.sh` and `checkapp.sh`.
- **`adbd` is started outside the normal init path.** The rootfs `S80adbd` script is dead because `rcS` never iterates `/etc/rc.d`. The running daemon comes from the Android-normal USB switch performed by `CPAAProxyEx`.
- **`mdnsd` is not in the rootfs.** It is shipped in the app partition and started by `startap.sh` and by `CPAAProxyEx`.

### 3.2 Runtime listeners

| Bind | Process | Port | Status |
|---|---|---|---|
| `0.0.0.0:80` | `UpdateServer` | 80/tcp | Bound to `0.0.0.0`; reachable over the AP |
| `0.0.0.0:<dynamic>` and `:::<dynamic>` | `CPAAProxyEx` | dynamic/tcp | Open |
| `127.0.0.1:5354` | `mdnsd` | 5354/tcp | Loopback only |
| No listener | `adbd` | 5037/tcp | Closed at runtime; static bind `0.0.0.0:5037` exists in the binary but is not reachable in the tested configuration |

Only port 80 was reachable from the AP for the web UI. Port 443 was closed, and there is no TLS listener.

### 3.3 The local HTTP API

`UpdateServer` is built on SHTTPD 1.42 and exposes exactly ten URI handlers:

`uploadappdatas`, `getboxsettings`, `getboxinfos`, `getcarlifeinfos`, `updateboxsettings`, `getupdatestatus`, `requestupdate`, `getlogs`, `factoryreset`, `setupp2p`.

There is no authentication, no session, no CSRF token and no authorization model. Responses carry `Access-Control-Allow-Origin: *`. The analyzed endpoints returned `200` without credentials. This is the staging surface for the confirmed root command injection in `getlogs` (SBX-2026-01) and the unsigned update path (SBX-2026-02).

## 4. Trust boundaries

| Boundary | Data crossing | Control observed | Residual issue | Status |
|---|---|---|---|---|
| Wi-Fi client ↔ AP | HTTP API requests and responses, DHCP | WPA2-PSK with a product-wide default passphrase; no API authentication, session, CSRF or TLS | Anyone who knows the default passphrase is inside the only boundary | Confirmed |
| Phone ↔ Bluetooth stack | Pairing, iAP2, AAP, HFP, phonebook | Bluetooth pairing; module/host authentication uses static AES keys | Link key and phone metadata are cached in cleartext on UDISK | Handshake confirmed; abuse inferred |
| Adapter ↔ vehicle head unit | Wired CarPlay/Android Auto | Vehicle-side protocol | Not analyzed in this audit | Unknown |
| USB host ↔ ADB | ADB transport and shell | `adbd` implements RSA host auth, but the master switch `ADB_AUTH_ENABLE` is unset by default | If the gadget becomes reachable, the default path is an unauthenticated root shell; it was not reachable in testing | Confirmed static; negative runtime |
| Adapter ↔ vendor | OTA metadata/firmware, activation JSON, log bundles | Plain HTTP; MD5 from the same archive for updates; static AES for one BT JSON path | On-path attacker or compromised server can supply firmware; no signature observed | Confirmed static; not observed live |
| App partition ↔ rootfs/kernel | Binaries, scripts, kernel modules | App is read-only Squashfs; rootfs overlay is writable; modules are unsigned | Root can persist through `/etc`, scripts or `awbase.ko` | Confirmed static; persistence not tested |
| Root ↔ kernel | Syscalls, modules, packet sockets | No LSM, seccomp, user namespaces or module signature enforcement | Root has no kernel-level containment; unsigned modules load | Confirmed static |

### 4.1 Trust-boundary diagram

The boxes group components by trust zone. Edges crossing a box boundary are the boundaries that matter. Solid edges are observed; dashed edges are inferred or not reachable in testing.

```mermaid
flowchart LR
  subgraph Adjacent["Adjacent / untrusted zone"]
    Client["Wi-Fi client"]
    Phone["Phone"]
    PC["USB host"]
  end

  subgraph Device["Adapter"]
    AP["AP + UpdateServer<br/>HTTP :80"]
    BTS["blueware<br/>BT stack"]
    Core["CPAAProxyEx"]
    ADBD["adbd"]
    Root["rootfs overlay + kernel"]
  end

  subgraph Vehicle["Vehicle zone"]
    HU["Head unit"]
  end

  subgraph Vendor["Vendor zone"]
    V["OTA / activation / log upload"]
  end

  Client -->|"WPA2-PSK; no API auth"| AP
  Phone -->|"BT pairing; iAP2 / AAP"| BTS
  PC -.->|"ADB auth off by default;<br/>not reachable in test"| ADBD
  AP -->|"local control and update"| Core
  BTS -->|"status and audio"| Core
  Core -->|"USB wired link"| HU
  Core -->|"root operations"| Root
  AP -.->|"plain HTTP; not observed"| V
```

The important architectural point is that the **Wi-Fi boundary and the management boundary are the same boundary**. The HTTP API has no credential layer of its own. Associating with the AP is sufficient to reach every handler. The Bluetooth path is a second, independent boundary that also carries long-lived pairing material.

## 5. Recovery path and `checkapp.sh`

`checkapp.sh` is a **one-shot check at 5 seconds**, not a watchdog.

1. `rc.final` starts `CPAAProxyEx`, `startap.sh` and `checkapp.sh CPAAProxyEx`, all in the background.
2. `checkapp.sh` sleeps 5 seconds, then runs `pgrep CPAAProxyEx`.
3. If `CPAAProxyEx` is running, the script exits without doing anything.
4. If `CPAAProxyEx` is not running, the script:
   - copies `/etc/hostapd.conf` to `/tmp/hostapd.conf`;
   - reads `devicename` from `/mnt/UDISK/boxsettings.ini`;
   - replaces the SSID template with the device name;
   - starts `hostapd -B /tmp/hostapd.conf`;
   - writes `/tmp/boxinfos.json`;
   - starts `/sbin/UpdateServer -root /etc/boxupdate/ -index_files index.html`.

Consequences:

- Recovery is entered only if the app is already absent at the 5-second mark. If `CPAAProxyEx` starts and crashes later, `checkapp.sh` has already exited and does not restart it. A reboot is required to re-enter recovery.
- The recovery AP uses the same `hostapd.conf` as normal operation, including the product-wide default WPA2 passphrase. The recovery web server therefore sits behind a known default key.
- `/sbin/UpdateServer` is byte-identical to the app-partition `UpdateServer` (same SHA-256). The unauthenticated API and the confirmed root command injection apply to the recovery instance as well.
- Recovery does **not** provide a separate hardened management path. It is the same code with a different document root.

## 6. Update and log paths

### 6.1 Update path

The update is **browser-driven**, not device-initiated:

1. The browser reads `/getboxinfos` for the hardware type and current version.
2. It fetches version metadata from the vendor's plain-HTTP OTA host.
3. It loops over `appdatas` chunks, sending each base64 chunk to `/uploadappdatas`.
4. `UpdateServer` appends the decoded chunk to `/tmp/appupdate/appupdate.tar`.
5. The browser calls `/requestupdate`.
6. `UpdateServer` runs `tar -xvf`, compares `md5sum app.img` with `appmd5sum.txt` from the **same archive**, unmounts `/mnt/app`, and writes the image to `/dev/by-name/app` with `dd`.

No signature, TLS, hardware check, version check or downgrade check was observed. The MD5 is supplied by the client in the same archive, so it does not authenticate the firmware. This is SBX-2026-02. The final flash step was not executed in testing.

### 6.2 Log path

1. The UI posts a JSON body to `/getlogs` with `datetime` and optional vehicle fields.
2. `UpdateServer` copies `app.log` and `dmesg` into `/tmp/logs`, appends a log-report block containing the client fields, and builds `tar -cvf "<webroot>/applogs-<fields>.tar" -C /tmp/logs .` through `system()`.
3. The response returns `{"logsurl": "applogs-....tar"}`.
4. The tar is written into the served web root and is downloadable by anyone on the AP.
5. The browser fetches the tar and, if the user chooses "upload logs", sends it to the vendor over plain HTTP.

The client-controlled fields are interpolated into the shell command. This is the confirmed command injection, SBX-2026-01. The same log bundle exposes the AP passphrase, network identifiers, phone name/MAC and Bluetooth link-key material (SBX-2026-09).

## 7. Corrections to stale or ambiguous claims

The audit notes and the earlier working report contain several statements that are either stale, imprecise or contradicted by later evidence. The public documents use the corrected versions below.

| Claim to avoid | Correct statement | Why |
|---|---|---|
| "The device has 8 MTD partitions." | It has **9**: `mtd0` `uboot` plus `mtd1`–`mtd8`. The kernel `partitions=` list starts at `mtd1`, which is why `mtd0` is easy to miss. | Runtime `/proc/mtd` lists `mtd0`–`mtd8`. |
| "The rootfs was built on 2025-09-09." | The rootfs vendor build ID is `tina.masnuo.20250829.041049` (**2025-08-29**). The kernel and U-Boot clock are 2025-09-09, and `rc.final` forces the system clock to `2025-09-09 13:12:32` on every boot. | `/etc/openwrt_release`; kernel build string; `rc.final`. |
| "The kernel is LZ4 and was not fully decompressed." | The kernel was **fully decompressed** to a 5,698,716-byte raw RISC-V `Image`; the embedded IKCONFIG was extracted and read. | Decompression and IKCONFIG extraction succeeded. |
| "OpenSSL may be present in the rootfs." | OpenSSL is **absent from both the app partition and the rootfs**. There is no `libssl`, `libcrypto`, `SSL_*` import or OpenSSL binary. The shttpd SSL capability string is compiled in but no TLS backend is linked. | `DT_NEEDED` and string scans of app and rootfs ELF objects. |
| "`checkapp.sh` is a watchdog." | It is a **one-shot check at 5 seconds**. It does not restart a crashed app and does not run continuously. | Script logic. |
| "ADB root access is available." | The daemon runs as root and host authentication is disabled by default in the binary, but the gadget did **not** enumerate as `18d1:4ee1` in 60 seconds and port 5037 was closed. Host access was not established. | ADB enumeration tests and runtime `netstat`. |
| "`UpdateServer` may run as root but this was not observed." | The `getlogs` child process returned `Uid: 0`, `Gid: 0` and full capability sets. Root is effectively confirmed **for that path**. | `/proc/self/status` captured through the injection. |
| "The device phones home for updates or telemetry." | The OTA download and log upload are **browser-driven**. The device was not observed making autonomous external requests in a 240-second idle capture or across a reboot. | Two negative capture windows; `wget`/`curl`/`nc` unavailable on the device. |
| "The firmware was flashed during testing." | The update path is statically supported, but the final flash step was **not executed**. Dynamic work used volatile `/tmp` markers and read-only dumps. | Test records and cleanup. |
| "`private.bin` is encrypted." | Encryption **cannot be confirmed**. It is 32 high-entropy bytes followed by `0xFF` filler, with no header, IV, tag or length field. It could be a key, seed, digest or ciphertext. | Structural and entropy analysis. |
| "mDNS leaks the serial number." | The TXT **keys** `serial_number` and `deviceID` exist, but their values were not observed. Say "may expose". | Static strings only; no mDNS capture. |
| "The logs contain 37 IPv4 addresses." | There are 37 IPv4 **occurrences**, all of the AP address `192.168.5.1`; that is one unique address. | Log scan. |
| "The BT cache contains three 16-byte keys." | It contains three 16-byte key values **plus** separate 16-byte `SMER` and `SMIR` values of unknown purpose. | TLV parse. |
| "No SUID binaries exist because extraction lost modes." | A mode-preserving Squashfs listing exists and shows **no SUID/SGID** among 265 non-directory rootfs entries and 43 app entries. On-disk extracted copies are `0644`, but the listing preserves modes. Ownership/UID-GID remains unknown. | Mode-preserving listing. |
| "hostapd is CCMP-only." | The config has `rsn_pairwise=CCMP` and also `wpa_pairwise=TKIP`. `wpa=2` still restricts the network to WPA2, but a downgrade discussion must not omit TKIP. | `hostapd.conf`. |
| "The bootloader sets `loglevel=3`." | The runtime dmesg shows `loglevel=3`, but the dumped U-Boot environment sets `loglevel=8` and `setargs_nand` passes `loglevel=${loglevel}`. The dmesg is a pre-existing capture and the env is a later dump; do not assert one value as current without noting the discrepancy. | dmesg vs `fw_printenv`. |
| "FEL, fastboot and recovery are accessible." | The interfaces are present in strings and environment (`boot_recovery`, `boot_fastboot=fastboot`, eGON FEL strings), but they were **not exercised**. | Static analysis only. |
| "USB AOA switches after about 10 seconds." | The observed switch occurs 1.5–7 seconds after the "switch usb to android mode" line, at 13–23 seconds absolute depending on boot. Treat "about 10 seconds" as approximate and unsourced. | `app.log` timestamps. |

## 8. Persistence surfaces

A root-level compromise can persist in several independent places:

| Surface | Writable | What persists | Integrity control |
|---|---|---|---|
| Root filesystem overlay (`rootfs_data`, JFFS2) | Yes | Any file under `/`, including `/etc` scripts, `/bin` binaries and `/etc/awbase.ko` | None observed |
| UDISK (JFFS2) | Yes | `boxsettings.ini`, `Keychains/`, `feasycom/`, `logs/`, and optionally `adb_keys` | None observed |
| App partition (`app`, Squashfs) | Only through the update path | Application binaries, libraries and web assets | MD5 from the same archive; no signature |
| U-Boot environment (`env`, `env-redund`) | Only with root (`fw_setenv`) or bootloader access | `parts_clean`, `boot_partition`, A/B counters | None observed |
| Kernel modules | Via the writable `/etc` overlay | `awbase.ko` is loaded from `/etc` on every boot; module signing is disabled | None observed |
| `/tmp` | Yes | Volatile only; core dumps may contain in-memory secrets | None; lost on reboot |

The practical persistence chain is: root execution → write to the overlay or UDISK → survive reboot. Replacing `/etc/awbase.ko` is a boot-time code-execution primitive because `rc.final` `insmod`s it from the writable overlay and the kernel does not verify module signatures. This was reasoned statically and **not tested end to end**.

## 9. Accuracy notes

- The boot chain is confirmed from scripts and dumps, not from an executed boot trace. The rootfs and kernel were not run on a host.
- `CPAAProxyEx` privileges are inferred from its operations; the process credentials were not read directly. `UpdateServer` privileges are confirmed only for the `getlogs` child.
- `wpa_supplicant` startup is inferred from a string; no boot-time process capture exists.
- The recovery instance of `UpdateServer` is byte-identical to the normal instance, but its runtime behavior was not separately exercised.
- The U-Boot environment dump and the pre-existing dmesg capture are from different times; where they disagree, both values are reported.
- The `private` partition was dumped but not decoded. Its role is unknown.
