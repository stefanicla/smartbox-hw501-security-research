# Firmware analysis — SmartBox HW501

This document records the acquisition, extraction and static analysis of the SmartBox HW501 firmware, the behavior of the main binaries, the key material found on the device, and the component/CVE assessment. It complements [device-overview.md](device-overview.md) and [architecture.md](architecture.md).

**Evidence rule.** Firmware and extracted files are untrusted data. No firmware binary was executed on the analysis host. Dynamic statements come from controlled tests on the tester's own unit on 2026-11-28. Raw secrets are described by type and length; key values, the AirPlay private seed, Bluetooth link keys, the root password hash, phone names/MACs, BSSIDs and host identifiers are not reproduced.

## 1. Status labels

These labels are used throughout the analysis:

- **Dynamically confirmed** — observed at runtime on the tested unit.
- **Statically confirmed** — direct code, config or file evidence; not executed.
- **Statically supported, not dynamically validated** — version, code path or logic supports the issue; no exploit was attempted.
- **Hypothesis** — plausible from design or version reasoning; not proven.
- **Negative** — looked for and not found, or a control is present/not applicable.
- **False positive/withdrawn** — a reported issue that does not apply.

Demonstrated impact is stated separately from inferred capability. A version inside a published CVE range is not proof of exploitability.

## 2. Acquisition and integrity

### 2.1 Application firmware

The app firmware was downloaded from the vendor's public OTA `appdatas` API in 118 chunks. The image is a Squashfs 4.0 XZ filesystem, 3,829,760 bytes, 51 inodes. The MD5 matches the vendor manifest `appmd5sum.txt`:

- MD5 `bafcba755def9f1d0220cb0005366fdd` — verified.
- SHA-256 `bcd3f13707d3191a45622ee6eb2e160746938b58370aab5693b01fcf0818be1b`.

This confirms transport integrity relative to the vendor. It does not establish authenticity: the manifest is served over the same plain-HTTP channel and there is no signature.

### 2.2 Device-derived artifacts

The rootfs, kernel, UDISK, `private` partition, U-Boot and environment are **not** part of the OTA. They were recovered from the tested unit by read-only dumps after the local `getlogs` command injection was confirmed. Dumps were compared by SHA-256 against retained originals and matched. The U-Boot environment was read with `fw_printenv`; `mtd0`, `mtd1` and `mtd2` were dumped separately.

### 2.3 Artifact hashes

Abbreviated values are shown as published. Hashes identify artifacts; they are not a trust statement.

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

## 3. Extraction and inventory

| Image | Format | Size | Contents |
|---|---|---:|---|
| `app.img` | Squashfs 4.0 XZ | 3,829,760 B, 51 inodes | `bin/`, `lib/`, `web/`, assets |
| Rootfs (`mtd5`) | Squashfs 4.0 zlib | 5 MiB, 324 inodes | BusyBox/OpenWrt-like root, init scripts, `adbd`, hostapd/wpa, recovery `UpdateServer` |
| Kernel (`mtd3`) | Android boot image | 4 MiB | Single LZ4-framed RISC-V `Image`; no ramdisk, no DTB |
| `rootfs_data` (`mtd6`) | JFFS2 | 512 KiB | Overlay upper/work (empty on the tested unit) |
| UDISK (`mtd8`) | JFFS2 | 1 MiB | Settings, keychain, Bluetooth cache, logs |
| U-Boot (`mtd0`) | Raw | 320 KiB | eGON.BT0 plus U-Boot payload |

### 3.1 App ELF inventory

The app partition contains 17 unique ELF objects across 19 path entries (`libatomic.so` and `libatomic.so.1` are symlinks to `libatomic.so.1.2.0`): 4 executables in `bin/` and 13 shared/real libraries in `lib/`.

| Object | Role |
|---|---|
| `bin/CPAAProxyEx` | Main daemon: CarPlay iAP2, Android Auto AOA/GAL, AirPlay, discovery, UI, process launching |
| `bin/UpdateServer` | SHTTPD 1.42 HTTP server with ten config/OTA/log handlers |
| `bin/blueware` | Vendor Bluetooth stack (BTstack fork): GAP, SDP, RFCOMM, L2CAP, A2DP, AVDTP, AVRCP, HFP, HID, BLE |
| `bin/mdnsd` | Apple mDNSResponder Engineering Build, 2025-04-06 |
| `lib/libAirPlay.so`, `lib/libAirPlaySupport.so` | Apple MFi AirPlay/CarPlay receiver code |
| `lib/libiAP2Link.so` | Apple iAP2Link V1.0.0 |
| `lib/libCoreUtils.so` | Apple-derived CoreFoundation/CFLite, CFPropertyList, Bonjour, MFi utility layer |
| `lib/libMSNUtils.so` | Mongoose 7.8 HTTP/DNS client utilities; yyjson |
| `lib/libprotobuf-lite.so` | Protocol Buffers C++ lite 3.14.0 |
| `lib/liblvgl.so` | LVGL 8.3.1 UI |
| `lib/libAudioConverter.so` | Fraunhofer FDK AAC encoder/decoder |
| `lib/libDecEncLib.so` | libyuv conversion and G2D display wrappers |
| `lib/libwebrtc_aec.so` | Legacy WebRTC AEC/AECM/NSX/AGC |
| `lib/libCarLifeStub.so` | Baidu CarLife integration stub |
| `lib/libdns_sd.so` | DNS-SD/Bonjour library |
| `lib/libatomic.so.1.2.0` | GNU libatomic 1.2.0 |

**Hardening summary.** All 17 app ELF objects are stripped. All four executables are non-PIE `ET_EXEC`, have partial RELRO (no `BIND_NOW`), no stack canary (`__stack_chk_fail`), NX stack and no FORTIFY (`__*_chk`) symbols. Shared libraries are `ET_DYN` with partial RELRO. `UpdateServer`, `CPAAProxyEx`, `blueware` and `libMSNUtils.so` import `system`/`popen` or both, plus `sprintf`/`strcpy`/`memcpy`. This does not prove a bug, but it raises the impact of any reachable memory-safety defect.

The rootfs has a different mixture: `hostapd` and `wpa_supplicant` are PIE with full RELRO; `busybox`, `adbd`, `UpdateServer`, `wpa_cli`, `iperf`, `fw_printenv` and `mkfs.jffs2` are non-PIE `ET_EXEC`. `UpdateServer`, `wpa_cli` and `rtwmap` have partial RELRO. No executable references `__stack_chk_fail` except glibc itself. NX is enabled everywhere.

### 3.2 No OpenSSL, no BusyBox in the app partition

- **OpenSSL is absent from the app partition and from the rootfs.** No ELF object has `libssl`/`libcrypto` in `DT_NEEDED`; no `SSL_*` import or OpenSSL string was found. `UpdateServer` contains the shttpd capability string `cannot add SSL socket, please specify certificate file`, but no TLS backend is linked.
- **BusyBox is not in `app.img`.** It is present in the rootfs at version 1.33.2.
- **No `telnetd`, `sshd`, `dropbear`, reverse shell or `nc -e`** was found in the app partition. This is a scoped negative result for the app partition only; it is not a proof of absence for the rootfs, kernel or bootloader.

## 4. Main application binaries

### 4.1 `CPAAProxyEx`

`CPAAProxyEx` is the central daemon. It implements the CarPlay/AirPlay receiver logic, Android Auto accessory handling, discovery, the local UI, and process launching. It also contains the command strings that start hostapd, udhcpd, mdnsd, blueware, the USB role switches and the ADB gadget.

Observed runtime behavior and strings:

- Starts `hostapd` with a config copied to `/tmp/hostapd.conf`.
- Starts `udhcpd` (rootfs or app config) and `mdnsd`.
- Starts `blueware` and the USB mode switches.
- Calls `/etc/switch_android_normal.sh 0x18d1 0x4ee1 0`, which leads to `setusbfunc.sh adb` and `adbd`.
- Listens on a dynamic TCP port (`0.0.0.0` and `::`); 39801 in the 2026-11-28 audit and 34509 in the 2026-12-06 validation.
- Contains a hardcoded MAC at file offset `0x1c5028` (redacted) near `srcvers` and `start update carplay_ctrl service`; its role is a developer/default identifier, not established.
- Contains `system`/`popen` and shell strings for Wi-Fi/P2P, `killall`, and `cat /sys/class/sunxi_info/sys_info|grep sunxi_serial`; the `chmod 777 %s` PTY helper is in `blueware`, not this binary.

Privilege is inferred as root from the mount, `killall`, USB-gadget and `dd` operations it performs; the process credentials were not read directly.

### 4.2 `UpdateServer`

`UpdateServer` is a stripped RISC-V ELF built on SHTTPD 1.42. It is launched by `CPAAProxyEx` as:

```
/tmp/UpdateServer -root /tmp/boxupdate/ -index_files index_cptowlcp.html
```

The web root is a RAM copy: `mkdir /tmp/boxupdate/ && cp -rf /mnt/app/web/* /tmp/boxupdate/`. No `-protect`, `-ssl`, `-dir_list` or access-control option is used on the command line, and no `.htpasswd` file exists in either web copy. Directory listing is active for `/js/` and `/css/`; path traversal is rejected.

The same binary is shipped as `/sbin/UpdateServer` in the rootfs and is byte-identical to the app copy. It is the recovery server started by `checkapp.sh`.

### 4.3 `blueware`

`blueware` is a vendor fork of BTstack (`ZA_NAS_BT01 V2.7.2 20250611`). Runtime configuration reports module type `BW2231`, UART `/dev/ttyS1` at 1,500,000 baud, cache path `/mnt/UDISK/feasycom/`, and enabled iAP2, AAP and HiCar; A2DP is disabled. It implements GAP, SDP, RFCOMM, L2CAP, A2DP, AVDTP, AVRCP, HFP, HID and BLE. It imports `system`, `chmod`, `strcpy`, `strcat`, `sprintf` and `memcpy`; a `system()` helper formats into a 4 KiB stack buffer and runs the command. The `chmod 777 %s` use on a PTY path is a local permission weakness; no externally reachable injection was proven.

### 4.4 `mdnsd`

`mdnsd` is Apple's open-source mDNSResponder, Engineering Build 2025-04-06. It is a generic responder and does not itself bake in CarPlay service records. It imports `strcpy`, `sprintf`, `strncpy` and `memcpy`, but no `system`/`popen`/exec family. It listens on UDP 5353 and exposes a control socket on `127.0.0.1:5354`. The actual TXT values, instance name and hostname were not observed.

## 5. `UpdateServer`

### 5.1 Handlers

Only ten URI handlers exist in the binary. There is no authentication, session, CSRF token or authorization model. Responses carry `Access-Control-Allow-Origin: *`.

| # | Method | Path | Input | Server-side effect | Status |
|---|---|---|---|---|---|
| 1 | GET | `/getboxinfos` | none | Reads `/tmp/boxinfos.json` and returns hardware type, versions and device name | Dynamically confirmed |
| 2 | GET | `/getcarlifeinfos` | none | Reads `/tmp/carlifeinfos.json` | Dynamically confirmed (`{}` when idle) |
| 3 | GET | `/getboxsettings` | none | Reads `/mnt/UDISK/boxsettings.ini` as `text/plain` | Dynamically confirmed |
| 4 | POST | `/updateboxsettings` | Form-urlencoded settings | Writes `/mnt/UDISK/boxsettings.ini` | Statically confirmed; not probed |
| 5 | POST | `/getupdatestatus` | empty | Queries in-flight update state | Dynamically confirmed (`{}`) |
| 6 | POST | `/uploadappdatas` | JSON with base64 `data`, `version`, `pos`, `count`, `datasize` | Decodes and appends the chunk to `/tmp/appupdate/appupdate.tar` | Statically confirmed; not probed |
| 7 | POST | `/requestupdate` | empty | Extracts the tar, checks MD5, unmounts `/mnt/app`, `dd`s to `/dev/by-name/app` | Statically confirmed; **not executed** |
| 8 | POST | `/getlogs` | JSON `datetime`, `carbrand`, `carmodel`, `carmakeyear`, `carproblem` | Copies logs, appends client fields, builds a tar into the web root | Dynamically confirmed |
| 9 | POST | `/factoryreset` | empty | `rm -rf /mnt/UDISK/*` | Statically confirmed; not probed |
| 10 | POST | `/setupp2p` | empty | Kills hostapd/wpa_supplicant, starts P2P + udhcpd, sets `wlan0 169.254.0.1` | Statically confirmed; not probed |

Read-only handlers: 1, 2, 3, 5. State-changing handlers: 4, 6, 7, 8, 9, 10. The absence of an auth handler in the binary, the absence of a `WWW-Authenticate` exchange in captures, and the 200 responses to unauthenticated requests establish that the tested endpoints have no credential boundary.

### 5.2 Update logic

The update flow is browser-driven:

1. `GET /getboxinfos` returns the current hardware type and version.
2. The browser fetches version metadata from the vendor's plain-HTTP OTA host.
3. For each chunk, the browser fetches base64 data from the vendor and posts it to `/uploadappdatas`.
4. `UpdateServer` decodes and appends the chunk to `/tmp/appupdate/appupdate.tar`.
5. `POST /requestupdate` triggers:
   - `tar -xvf /tmp/appupdate/appupdate.tar -C /tmp/appupdate/`;
   - `md5sum /tmp/appupdate/app.img` compared with `appmd5sum.txt` extracted from the **same archive**;
   - `umount /mnt/app`;
   - `dd if=/tmp/appupdate/app.img of=/dev/by-name/app ...`.

No signature, TLS, hardware check, version check or downgrade check was observed. The MD5 is not an authenticity control because the client supplies both the image and the checksum in the same archive.

```mermaid
flowchart TD
  UI["Browser UI"] -->|"GET /getboxinfos"| US["UpdateServer :80"]
  UI -.->|"GET version metadata and appdatas<br/>plain HTTP"| Vendor["Vendor OTA host"]
  UI -->|"POST /uploadappdatas<br/>base64 chunk"| US
  US -->|"append"| TAR["/tmp/appupdate/appupdate.tar"]
  UI -->|"POST /requestupdate"| US
  US -->|"tar -xvf"| TAR
  US -->|"md5sum app.img vs appmd5sum.txt<br/>both from the same archive"| MD5["Self-supplied MD5 check"]
  MD5 -->|"match"| DD["dd to /dev/by-name/app"]
  DD -->|"reboot or re-plug"| Boot["New app partition"]
```

Solid arrows are evidenced by code; the dashed vendor leg is browser-driven and was not observed. The final `dd` step was not executed in testing.

**Status.** SBX-2026-02: statically confirmed; final flash not executed. The demonstrated impact is the presence of an unsigned, unauthenticated replacement path. Persistent compromise is inferred from the code, not observed.

### 5.3 Log sink and command injection

`getlogs` builds a tar archive in the served web root. The command string is conceptually:

```
tar -cvf "<webroot>/applogs-<fields>.tar" -C /tmp/logs .
```

Four `%s` fields come from the client JSON (`datetime`, `carbrand`, `carmodel`, `carmakeyear`; `carproblem` is appended to the log report). The handler concatenates them into the shell command and executes it through `system()`. Because the command is passed to a shell, shell metacharacters in a client-controlled field are interpreted before `tar` runs.

This is the mechanism, not a separate bug. The `logsurl` response reflects the same value, which is why an injected value appears in the filename and the command substitution executes.

```mermaid
flowchart LR
  Req["POST /getlogs<br/>client fields"] --> H["getlogs handler"]
  H -->|"formats with client values"| Cmd["shell string:<br/>tar -cvf webroot/applogs-fields.tar -C /tmp/logs ."]
  Cmd -->|"system()"| Shell["/bin/sh"]
  Shell -->|"client metacharacters are interpreted"| Exec["command executes as root"]
  Shell -->|"archive written"| Web["file in served web root"]
  Web -->|"GET logsurl"| DL["downloadable log bundle"]
```

No payload is reproduced here. In the controlled test, a benign marker written through the `datetime` field was retrievable over HTTP, and a second benign request wrote `/proc/self/status`, which reported `Uid: 0 0 0 0` and `Gid: 0 0 0 0` with full capability sets. Markers and temporary archives were removed afterwards; only volatile `/tmp` files were created.

**Status.** SBX-2026-01: dynamically confirmed. Demonstrated impact: command execution as root for a client that can reach port 80. The attacker must first associate with the AP; this is local/adjacent, not Internet-exposed.

**Log exposure.** The same tar is written into the web root and is downloadable by anyone on the AP. It contains `app.log`, `dmesg.log` and `bt.log`, including the AP passphrase, SSID/BSSID, chip ID, phone name/MAC and Bluetooth link-key material. This is SBX-2026-09.

### 5.4 Privileges

`UpdateServer` performs mounts, `killall`, writes to `/dev/by-name/app` and `rm -rf /mnt/UDISK/*`. The `getlogs` child returned `Uid/Gid 0` and full capability sets, so root is confirmed for that path. Root for the other handlers is inferred from the same process and operations.

## 6. `CPAAProxyEx`: activation, licensing and endpoints

### 6.1 Activation and licensing

`CPAAProxyEx` contains an activation/licensing state machine:

- Strings for `http://124.222.149.224/act.php?fun=timestamp`, `...?fun=activation` and `...?fun=actstatus`.
- A JSON body with `sign`, `hwtype`, `timestamp`, `cpuid`, `mfiid` and `osinfo`.
- `osinfo` is the output of `cat /proc/version`.
- Local license check: `check license status:1` at about 1.833 s after boot on the tested unit.

The unit was already licensed, so no activation request was observed. The activation flow on a genuinely unlicensed unit was not exercised. The device did not contact the activation host at boot in the tested configuration.

### 6.2 External endpoints

All endpoints are plain HTTP. None was observed being contacted by the device itself.

| Endpoint | Method | Data | Purpose | Status |
|---|---|---|---|---|
| `http://43.138.184.52/index.php?fun=lastversion&hw=501` | GET | Hardware type, version | Version metadata and changelog | Statically confirmed; browser-driven |
| `http://43.138.184.52/index.php?fun=appdatas&hw=501&version=N&pos=N` | GET | Hardware type, version, chunk index | Base64 firmware chunk | Statically confirmed; browser-driven |
| `http://43.138.184.52/appupdate/hw501_historyversion.json` | GET | Hardware type | Version history | Statically confirmed; browser-driven |
| `http://43.138.184.52/upload_logs/hw501/<logsurl>` | PUT | Log tar plus vehicle brand/model/year/problem | User-initiated log upload | Statically confirmed; browser-driven; not observed |
| `http://124.222.149.224/act.php?fun=timestamp` | GET (inferred) | Timestamp | Time reference for licensing | Statically confirmed; not observed |
| `http://124.222.149.224/act.php?fun=activation` | POST | `sign`, `hwtype`, `timestamp`, `cpuid`, `mfiid`, `osinfo` | Device activation/licensing | Statically confirmed; not observed |
| `http://124.222.149.224/act.php?fun=actstatus` | GET (inferred) | Activation ID/token | License status | Statically confirmed; not observed |
| `http://49.234.37.233:8000/auth_request` | POST | JSON with `user_name`, `user_passkey`, `bt_mac`, `wifi_mac`, `cpu_id`, `flash_id`, `sn_id`, `other_id`, `random_id`; AES-128-ECB envelope | Bluetooth module/auth request | Statically confirmed; JSON send **not demonstrated** |

Test/development URLs such as `httpbin.org`, `10.0.20.1`, `www.apple.com`, `libusb.info` and `videolan.org` are library or development residue and are not device endpoints.

### 6.3 What was actually observed

- Two passive windows — 240 seconds idle and a reboot — captured **no autonomous external traffic** to these hosts or any other external host. The 240-second capture saw 109 packets; the reboot capture saw 188 packets. Both were dominated by local HTTP, DHCP and ARP.
- The unit was already licensed. Activation at boot was therefore not triggered.
- The OTA download and log upload are initiated by the browser UI, not by the device.
- `wget` is not available on the device; `curl` and `nc` were not found in standard paths, so no external HTTP request could be generated from the device shell for testing.

**Status.** SBX-2026-06 / SBX-2026-09 privacy exposure is confirmed for stored data and the log bundle. Telemetry is **not** confirmed; the negative capture result is a statement about two windows, not about all firmware states.

## 7. `blueware` and `mdnsd`

### 7.1 Bluetooth authentication handshake

At startup, before any phone connects, `blueware` and `CPAAProxyEx` perform a local module/host authentication:

```
TX +APPAUTH=<dongle BT MAC>,0
TX +AUTHREQ=<dongle BT MAC><32-byte body>     (76 hex characters)
RX AT+AUTHRSP=<32-byte body>                  (64 hex characters)
TX +APPAUTH=<dongle BT MAC>,1
```

- The challenge is a 12-hex-character (6-byte) MAC prefix followed by 64 hex characters (32 bytes).
- The response is 32 bytes, represented as 64 hex characters.
- The exchange occurs at BT-stack initialization, about 6–7 seconds after boot, before the phone connects. It is a module/host authentication, **not** the phone link key.
- The 32-byte body was identical in 27 of 28 boots, consistent with a static-key construction rather than a fresh per-boot nonce. Replay weakness is inferred.
- The shared key is present in both `blueware` and `CPAAProxyEx`; the exact AUTHRSP arithmetic was not fully recovered because of Andes vendor instructions.

### 7.2 Hardcoded key material (types only)

`blueware` contains two 16-byte ASCII AES-128 keys in `.rodata`:

- One key is used only by `blueware` for the JSON envelope.
- The other is shared with `CPAAProxyEx` and used for the AT authentication handshake.

The keys are static and shipped in the firmware. Anyone with the firmware can decrypt envelopes built with the first key and compute or verify the second. No key values are reproduced. This is SBX-2026-11.

The JSON builder also uses AES-128-ECB with no IV and no chaining, then base64. ECB leaks block equality (for example, repeated empty-field blocks are identical). The `random_id` field is generated with `srand(time(NULL) + counter)` and `rand()`, not a CSPRNG, and is reused as a 16-byte block appended to the encrypted blob.

**Important ambiguity.** The builder constructs a base64 JSON envelope, then clears the buffer and rebuilds it as a 12-hex MAC plus a 64-hex AES blob before the only callback. The observed runtime `AUTHREQ` matches the MAC-plus-hex layout, not the JSON. Whether the JSON envelope is dead code, sent by another path, or a leftover is unresolved. The HTTP POST to the BT auth host is therefore statically supported but **not demonstrated**.

### 7.3 mDNS services and TXT keys

`mdnsd` is a generic responder; the CarPlay/AirPlay stack registers services through the Bonjour API. Service types found in the app binaries:

| Type | Evidence |
|---|---|
| `_carplay-ctrl._tcp` | `CPAAProxyEx`, `libAirPlay.so` |
| `_airplay._tcp` | `CPAAProxyEx`, `libAirPlay.so` |
| `_raop._tcp` | `libCoreUtils.so` |
| `_mfi-config._tcp` | `libCoreUtils.so` |
| `_hap._tcp` | `libCoreUtils.so` (HomeKit browse type) |
| `_airport._tcp`, `_http._tcp` | `libCoreUtils.so` (browse types) |
| `_services._dns-sd._udp`, `_sleep-proxy._udp`, `_ubd._tcp` | `mdnsd` meta-services |

TXT keys present in the binaries: `model`, `deviceID`, `serial_number`, `features`, `extendedFeatures`, `srcvers`, `protovers`, `manufacturer`, `statusFlags`, `name`. **Values were not observed.** mDNS is unauthenticated link-local multicast, so any host on the same LAN/AP can enumerate services and query records. Whether `serial_number` or `deviceID` is actually populated is unconfirmed. This is SBX-2026-12: statically inferred, values not observed.

### 7.4 iAP2, AAP, HiCar and AOA

- iAP2 is enabled and uses MFi platform hooks (`MFiPlatform_CopyCertificate`, `MFiPlatform_CreateSignature`, `MFiPlatform_Initialize`). No PEM certificate or private key was found embedded in the library; `MFI_X509_PATH` points to a runtime file.
- AAP (Android Auto accessory protocol) is enabled and uses SPP/RFCOMM. Runtime logs show `+AAPSTAT=2` then `3`, and `+AAPDEV=<phone MAC><0xFF><phone name>` (redacted).
- HiCar is enabled and reports `+HC1STAT=1`, `+HC2STAT=1`.
- AOA is observed on USB connect: "switch usb device to accessory mode", "switch usb to aoa mode", "open usb_accesory succssed!" and "start aoa thread".
- iAP2 authentication is one-way: the phone authenticates the accessory, but the accessory does not authenticate the phone. A rogue client could send "auth success" and request accessory Wi-Fi configuration. This is a design weakness described in public CarPlay research; the specific credential-exchange path was not statically confirmed on this device. Treat it as a hypothesis, not a demonstrated attack.

## 8. Keychain and Bluetooth cache

### 8.1 AirPlay pairing identity

`Keychains/default.keychain` is a 633-byte Apple binary plist with one `kSecClassGenericPassword` item:

| Attribute | Value |
|---|---|
| Service | `AirPlay Pairing Identity` |
| Access group | `com.apple.airplay.pairing` |
| Accessibility | `kSecAttrAccessibleAlways` (weakest class) |
| Synchronizable | `true` |
| Type | `0x41504964` = `APId` |
| `kSecValueData` | 129 ASCII bytes |

The 129-byte value is ASCII `hex(64) + "+" + hex(64)`: a 32-byte Ed25519 public key and a 32-byte Ed25519 private seed. The private seed was mathematically verified to derive the stored public key. The private seed is stored **in clear text**.

Impact: an attacker with root, physical flash access or a working ADB shell can extract a complete long-term AirPlay receiver identity and sign as this accessory. Impersonation toward controllers that pinned the genuine public key and pairing-trust abuse are **inferred**, not demonstrated. The identity does **not** by itself decrypt past AirPlay sessions: session keys are derived through Curve25519 ECDH. No key bytes or UUIDs are reproduced.

`kSecAttrAccessibleAlways` means no lock-state protection; `Synchronizable=true` marks the item as syncable/backup-eligible, which is inappropriate for a long-term private key. Whether the same identity is reused by the HomeKit path is unknown.

### 8.2 Bluetooth cache

`feasycom/<dongle BT MAC>.tlv` is a 1,552-byte `ZABT` container:

- `BTL` records: 3-byte magic, `u8` type, `u32` big-endian payload length.
- `SMER` / `SMIR` records: 4-byte magic, `u32` big-endian length.
- Five non-empty `BTL` records (type `0x0f` ×2, type `0x0e` ×3), two empty `BTL` records, one 16-byte `SMER` and one 16-byte `SMIR`.

Per-device record structure (no values):

| Offset | Field |
|---:|---|
| 0 | `u32` record index |
| 4 | 6-byte phone BT MAC |
| 10 | 16-byte high-entropy value (key) |
| 26 | 2-byte unknown trailer |
| 28 | `u32` = 5 |
| 32 | `u8` name length + 1 |
| 33 | `u8` = `0x01` |
| 34 | NUL-terminated phone name |
| after name | `02 06` + 6 zero bytes, then zero padding |

The cache covers 2 distinct phones, 2 names, 2 MACs and 3 distinct 16-byte key values. One value is a **real BR/EDR link key**: it is byte-identical to the `Get Link Key` value printed three times in `bt.log`. The other two are inferred bond keys. The `SMER` and `SMIR` values are 16 bytes each with unknown purpose.

Impact: plaintext phone names, phone BT addresses and at least one real link key are stored with no encryption or integrity protection. With the link key and the phone's BD_ADDR, an attacker can authenticate as the paired phone and derive link-encryption keys for new connections; the dongle auto-connects HFP/AAP to the stored address at boot. Phone impersonation and auto-reconnect abuse are **inferred**, not demonstrated. The cache is SBX-2026-06 material.

`bt_info` (256 bytes) contains only the dongle's BT MAC, name and configuration flags; it has no phone data. The 8-byte `<other>.tlv` is only the `ZABT` header, an empty cache.

### 8.3 Other UDISK files

| File | Content | Sensitivity |
|---|---|---|
| `boxsettings.ini` | AP channel, device name, hardware status, last type, `LastAADevAddr` | Last Android Auto phone BT MAC is a personal identifier (redacted) |
| `car_00000000.ini` | HID consumer-control descriptor; serial number is `00000000` placeholder | Product configuration, not personal |
| `logs/app.log` | 283,118 bytes, 4,290 lines, 28 boots; AP passphrase, SSID/BSSID, chip ID, phone name/MAC, 28 `AUTHREQ` frames | Personal identifiers and network metadata |
| `logs/dmesg.log` | Empty in the UDISK copy | — |
| `bt.log` | Outside UDISK but included in the downloadable log bundle; contains the link key three times | Secret and personal data |

`app.log` contains 168 MAC-like tokens and 37 IPv4 **occurrences**, all of the AP address `192.168.5.1` (one unique address). The targeted scan did not find a home/client Wi-Fi SSID or passphrase, a user password, an account token or a serial number. That is absence of evidence for the patterns checked, not proof that no other secret exists. The log bundle is downloadable by anyone on the AP (SBX-2026-09).

### 8.4 `private.bin`

The `private` partition (`mtd4`) is 65,536 bytes:

- Bytes `0x0000–0x001F`: 32 high-entropy bytes (29 distinct values, entropy 4.78 bit/byte).
- Bytes `0x0020–0xFFFF`: all `0xFF` (65,504 bytes).
- No strings, no magic (`ELF`, gzip, `UBI#`, `FDT`, `ZABT`, `ANDROID`, `AES`, `Salted`), no duplicate 16-byte blocks other than the `0xFF` filler.

This is consistent with an erased 64 KiB flash region with a single 32-byte provisioned value. It could be a raw 256-bit key/seed (AES-256, Ed25519 seed, HMAC key), a SHA-256 digest, or a 32-byte ciphertext. There is no header, IV, tag or length field, so **encryption cannot be confirmed**. The blob does not match the AirPlay key halves, the TLV keys, `SMER`/`SMIR`, the `AUTHREQ` bodies, the phone MACs or the chip ID. Its purpose and provisioning source are unknown.

### 8.5 Key-material summary

| Material | Type | Length | Storage | Status |
|---|---|---|---:|---|
| AP WPA2 passphrase | Numeric factory default | 8 characters | `hostapd.conf`; `CPAAProxyEx` `.rodata`; printed in `app.log` | Confirmed; value not reproduced; product-wide |
| AES-128 key A | ASCII key | 16 bytes | `blueware` `.rodata` | Confirmed static; JSON envelope; value not reproduced |
| AES-128 key B | ASCII key | 16 bytes | `blueware` and `CPAAProxyEx` | Confirmed static; AT auth; value not reproduced |
| AirPlay Ed25519 public key | Ed25519 public key | 32 bytes | `default.keychain` | Confirmed |
| AirPlay Ed25519 private seed | Ed25519 private seed | 32 bytes | `default.keychain`, clear text | Confirmed |
| Bluetooth BR/EDR link key | Link key | 16 bytes | `feasycom/*.tlv`; matches `bt.log` | Confirmed |
| Bluetooth bond key(s) | Bond key (inferred) | 16 bytes each | `feasycom/*.tlv` | Inferred |
| `SMER` / `SMIR` | Unknown key-sized values | 16 bytes each | `feasycom/*.tlv` | Unknown |
| Root password | Traditional DES crypt | 13 characters | `/etc/shadow` | Confirmed hash; not cracked; not reproduced |
| `private.bin` scalar | High-entropy value | 32 bytes | `mtd4` | Unknown; not confirmed encrypted |
| Hardcoded MAC | MAC address | 6 bytes | `CPAAProxyEx` offset `0x1c5028` | Confirmed; redacted |
| Local BT PIN | Default PIN (inferred) | 4 digits | `blueware` value table | Inferred; not confirmed at runtime; not reproduced |
| mDNS TXT values | Service metadata | variable | Runtime | Keys present; values not observed |

## 9. Rootfs, kernel and U-Boot

### 9.1 Rootfs components

| Component | Version | Notes |
|---|---|---|
| Distribution | OpenWrt 21.02-SNAPSHOT / Tina Linux 5.0 | Target `v821-ipc_t/generic`; vendor build `tina.masnuo.20250829.041049` |
| glibc | 2.35 | Not musl; full runtime including `ld-linux-riscv32-ilp32d` |
| BusyBox | 1.33.2 | Built 2025-03-01; `ash`, `awk`, `tar`, `netstat`, `crond`, `udhcpd`, `insmod` present |
| hostapd / wpa_supplicant | 2.10-devel | PIE, full RELRO; WPA2-PSK config, no SAE/EAP/RADIUS |
| adbd | Vendor/AOSP, no version string | Root daemon; `ADB_AUTH_ENABLE` gated; shell `/bin/sh` |
| UpdateServer | SHTTPD 1.42 | Byte-identical to app copy |
| iperf | 2.0.13 | Manual diagnostic tool; not auto-started |
| expat | 2.2.10 | No rootfs ELF links it |
| zlib | 1.2.11 | Used by `mkfs.jffs2` and `libunwind` only |
| libubox / libubus | 20210516 / 20210630 | OpenWrt 2021 snapshots; no known CVE |
| mtd-utils | 2.1.2 | `mkfs.jffs2` |
| U-Boot userland | 2021.01 | `fw_printenv` / `fw_setenv` only |
| OpenSSL | Absent | No `libssl`/`libcrypto`, no `SSL_*` imports |
| musl | Absent | glibc system |
| `nscd` | Absent | — |
| `telnetd` / `sshd` / `dropbear` | Not found | App partition negative; BusyBox `telnetd` applet not exposed as a symlink |

The rootfs is old but rebuilt: BusyBox 1.33.2 (2021), hostapd/wpa 2.10-devel (2022 branch), glibc 2.35 (2022), zlib 1.2.11 (2017), expat 2.2.10 (2021), built with a 2024/2025 toolchain and a 2025-08-29 vendor build ID. Version strings alone do not show which vendor patches were applied.

### 9.2 Kernel

The kernel is Linux 5.4.220 PREEMPT for RV32 (`sun300iw1p1`, Allwinner V821, AndesV5), built 2025-09-09 with GCC 10.4.0. It is an Android boot image containing a single LZ4-framed raw `Image`, with no initramfs and no DTB. The image was fully decompressed (3,457,864 bytes compressed to 5,698,716 bytes) and the embedded IKCONFIG (104,134 bytes) was extracted.

| Control | Status |
|---|---|
| KASLR | Off (option absent on RISC-V 5.4; no `Kernel Offset` in dmesg) |
| Kernel text/rodata W^X | Off (`STRICT_KERNEL_RWX` absent; dmesg: "This architecture does not have kernel memory protection") |
| Stack protector | Off |
| FORTIFY_SOURCE | Off |
| Hardened usercopy | Off |
| Init-on-alloc/free | Off |
| Slab freelist hardening | Off |
| Page poisoning | Off |
| VMAP_STACK | Off |
| LSM (SELinux/AppArmor/Yama/lockdown) | Off (`CONFIG_MULTIUSER=n` makes `CONFIG_SECURITY` unavailable) |
| seccomp | Off |
| User namespaces | Off (`CONFIG_MULTIUSER=n`) |
| Module signing | Off; no `.module_sig` |
| Module versioning | Off |
| `/dev/mem`, `/dev/kmem` | Absent |
| kexec | Off |
| SysRq | Off |
| KALLSYMS / kcore | Off |
| dmesg restriction | Unrestricted |
| `/proc/config.gz` | Exposed (`IKCONFIG_PROC=y`) |
| debugfs | Compiled; mount state not observed |
| io_uring | Enabled |
| Raw packet sockets | Enabled |
| Stack canary in userland | Absent in analyzed executables |

Kernel strings contain no URLs or IPv4 addresses, no reverse-shell/telnet/ssh references and no hardcoded credentials; the only domain-like string is a radio-driver product name (`www.masterkit.ru MA901`), which is benign. `/bin/sh` appears only in the standard init fallback. This is a negative string scan, not a proof of absence of a logic-level backdoor; no disassembly or data-flow review of the kernel was performed.

Two kernel modules exist and both are unsigned:

| Module | Path | Size | Role |
|---|---|---:|---|
| `8733bs.ko` | `/lib/modules/5.4.220/8733bs.ko` | 1,586,560 B | Realtek RTL8733BS SDIO Wi-Fi driver, `v5.14.1-46-gc99202c57.20220113`, rebuilt 2025-08-28 |
| `awbase.ko` | `/etc/awbase.ko` | 5,068 B | Allwinner AWBASE Driver 1.0.0 |

`rc.final` runs `insmod /etc/awbase.ko`. `/etc` is the writable `rootfs_data` overlay, so replacing this module is a boot-time code-execution primitive if the overlay is writable. This is inferred and **not tested end to end**. The configuration also declares AIC8800 and ATBM drivers as modules, but only RTL8733BS and `awbase` were found in the extracted tree.

### 9.3 U-Boot and boot security

`mtd0` contains Allwinner eGON.BT0 (about 45 KiB) followed by a U-Boot payload. The U-Boot environment contains:

- `bootcmd=run setargs_nand boot_normal`;
- `boot_normal=sunxi_flash read 82000000 ${boot_partition};bootm 82000000`;
- `boot_recovery` and `boot_fastboot=fastboot`;
- `bootdelay=0`, `selinux=0`;
- `loglevel=8` in the dumped environment, while the pre-existing runtime dmesg shows `loglevel=3` and `console=` empty;
- **no `verify` or `secure` variable**.

eGON.BT0 strings include `sunxi-secure`, "not support rsa, use software if you need", early/crashdump `jump fel`, and `sunxi_sha_calc_with_software`. No secure or verified boot was observed. FEL, fastboot and recovery interfaces are present in strings and environment, but they were **not exercised**.

The runtime command line has `console=` empty and the kernel logged "unable to open an initial console". `/etc/inittab` nevertheless configures `/dev/console::respawn:-/bin/sh`, a root shell with no login. Physical UART reachability of that shell is uncertain because no console was selected at boot; UART0 `earlyprintk` is active.

## 10. Component and CVE inventory

### 10.1 App components

| Component | Version | Evidence |
|---|---|---|
| Simple HTTPD (shttpd) | 1.42 | `1.42` string, `shttpd-1.42/src/...`, `_shttpd_put_dir`, `PUT Error` |
| Cesanta Mongoose | 7.8 | `7.8` and `Mongoose v.%s`; client-only usage; `MG_TLS=none` |
| Protocol Buffers C++ lite | 3.14.0 | Build path `protocolbuffers-v3.14.0`; library version not embedded |
| LVGL | 8.3.1 | `lvgl-8.3.1` |
| Apple mDNSResponder | Engineering Build 2025-04-06 | Build string; no numeric version |
| BTstack vendor fork | `ZA_NAS_BT01 V2.7.2 20250611` | Version string and source paths |
| Apple AirPlay receiver SDK | `AirPlay/320.17.3` marker; exact SDK version not embedded | Apple MFi source names |
| Apple iAP2Link | V1.0.0 | Version string |
| Fraunhofer FDK AAC | Unknown, 2.0.x-era | `AAC Decoder Lib`, `aacDecoder_*` |
| x264 | Approximately core 164 (2003-2022) | Copyright string; encoder only |
| WebRTC AEC/NSX/AGC | Legacy, unknown snapshot | Symbol set |
| libyuv | Unknown | Conversion symbols |
| yyjson | Unknown | Symbols |
| Gladman AES | Unknown | Source path |
| GNU libatomic | 1.2.0 | Filename and GCC 10.4.0 `.comment` |
| OpenSSL | Absent | No dependency, string or import |
| BusyBox | Absent from `app.img` | Rootfs only |

### 10.2 CVE and applicability summary

| Component | Version | Issue | Status | Reachability / note |
|---|---|---|---|---|
| shttpd (`UpdateServer`) | 1.42 | CVE-2011-2900, `_shttpd_put_dir` PUT overflow | Statically supported, not dynamically validated | PUT handler and `_shttpd_put_dir` present; `put_auth`/config unknown; RISC-V adaptation required |
| shttpd (`UpdateServer`) | 1.42 | No TLS backend linked | Negative (no TLS) | Management and OTA are plaintext; MITM possible |
| Mongoose (`libMSNUtils`) | 7.8 | CVE-2026-52056, `skip_chunk` OOB read | Statically supported, not dynamically validated | Plaintext HTTP client; needs MITM/malicious server and chunked encoding |
| Mongoose | 7.8 | CVE-2026-52064, sequential DNS TXID | Statically supported, not dynamically validated | DNS spoofing of plaintext activation/OTA |
| Mongoose TLS | 7.8 | CVE-2026-11404 / 5246 / 2968 | Negative | `MG_TLS=none`; no TLS code compiled in |
| protobuf C++ lite | 3.14.0 | CVE-2022-1941, MessageSet OOM | Hypothesis | Only if the app schema uses MessageSet; unproven |
| LVGL | 8.3.1 | No CVE identified | Negative (no CVE) | Local UI with attacker-influenced text/images; unproven |
| mDNSResponder | Build 2025-04-06 | CVE-2015-7987 / 7988 | Negative | 2025 build postdates the 2015 fix |
| mDNSResponder | Build 2025-04-06 | CVE-2024-44183 / CVE-2025-31222 | Negative (not demonstrated) | Apple-platform integration issues; not demonstrated on this Linux daemon |
| BTstack vendor fork (`blueware`) | `ZA_NAS_BT01 V2.7.2 20250611` | CVE-2026-28526 / 28527 / 28528, AVRCP OOB read | Statically supported, not dynamically validated | AVRCP code present; upstream base and vendor backports unknown |
| BTstack vendor fork | Same | CVE-2026-93015, A2DP SEP OOB write | Statically supported, not dynamically validated | A2DP/AVDTP code present; backport unknown |
| Apple AirPlay SDK | Exact SDK not embedded | CVE-2025-24132, zero-click RCE | Hypothesis | Firmware date postdates Apple's fix, but vendor patch status unknown |
| Apple AirPlay SDK | Exact SDK not embedded | CVE-2025-30422, integer/buffer overflow | Hypothesis | Same uncertainty |
| iAP2Link | V1.0.0 | One-way authentication design; no CVE | Hypothesis | Rogue client may obtain Wi-Fi credentials; device-specific path unconfirmed |
| Fraunhofer FDK AAC | Unknown, 2.0.x-era | CVE-2019-9283 / CVE-2020-0279 / CVE-2023-21282 | Hypothesis | Malicious AAC over AirPlay/CarPlay/BT; version not embedded |
| x264 | Approximately core 164 | CVE-2025-25467 | False positive/withdrawn | Not an x264 issue; encoder-only use |
| glibc | 2.35 | CVE-2023-4911 (Looney Tunables) | Hypothesis | Version in range; needs SUID + local shell; no SUID found in the mode-preserving listing, ownership unknown |
| BusyBox | 1.33.2 | CVE-2022-48174, ash stack overflow | Statically supported, not dynamically validated | `ash` is `/bin/sh`; root already available, low incremental impact |
| BusyBox | 1.33.2 | CVE-2021-42378…42386, awk UAF family | Statically supported, not dynamically validated | `awk` present; no attacker-controlled awk found |
| BusyBox | 1.33.2 | CVE-2021-42374…42377 | Negative | Fixed in 1.33.2 |
| hostapd / wpa_supplicant | 2.10-devel | CVE-2023-52160, PEAP bypass | Negative | No EAP network configured; PSK/P2P only |
| hostapd / wpa_supplicant | 2.10-devel | SAE / RADIUS / H2E CVEs | Negative | WPA2-PSK, no SAE/RADIUS |
| zlib | 1.2.11 | CVE-2018-25032; CVE-2022-37434 | Statically supported, not dynamically validated | Only `mkfs.jffs2`/`libunwind`; no network consumer |
| expat | 2.2.10 | CVE-2022-43680; CVE-2023-52425; CVE-2024-45490…45492 | Statically supported, not dynamically validated | No rootfs consumer found by `DT_NEEDED` scan |
| Linux kernel | 5.4.220 | Post-baseline CVEs (for example CVE-2024-1086, CVE-2023-0386) | Hypothesis | Vendor backports unknown; no userns/LSM/seccomp; no unprivileged context observed |
| rtl8733bs driver | `v5.14.1-46-gc99202c57.20220113` | No specific public CVE found | Negative (no CVE found) | Radio-adjacent; out-of-tree vendor driver |
| adbd | Vendor/AOSP, no version | No CVE mapping; configuration issue | Statically confirmed (config) | Root daemon; auth disabled by default; host access not established |
| U-Boot / eGON.BT0 | 2021.01 userland; bootloader unknown | No specific CVE claimed | Negative (no secure boot observed) | FEL/fastboot/recovery present but not exercised |

**Interpretation.** Most rows are "version in range" or "code path present", not proof of exploitability. The highest-impact candidate is the AirPlay SDK, because a zero-click receiver bug would sit directly on the wireless CarPlay path, but the SDK patch level is unknown. The clearest demonstrated impact remains the local `getlogs` root command injection, not any CVE.

## 11. Public findings

The public repository records twelve findings under `SBX-2026-*`. The table maps them to the technical evidence and preserves the legacy `F*` references. Internal evidence IDs `E1–E35` from the original audit are retained in the evidence index; they are not renumbered here.

| ID | Title | Component | Status | Demonstrated vs inferred | Legacy |
|---|---|---|---|---|---|
| SBX-2026-01 | Unauthenticated root command injection via `/getlogs` | `UpdateServer` (SHTTPD 1.42) | Dynamically confirmed | Demonstrated: root command execution and marker readback. Inferred: broader post-exploitation. | F5; F1/F4 preconditions |
| SBX-2026-02 | Unauthenticated firmware replacement without signature verification | `UpdateServer` update handler | Statically confirmed; final flash not executed | Demonstrated: unsigned update logic. Inferred: persistent replacement. | F3, F17 |
| SBX-2026-03 | Unauthenticated local management API with permissive CORS and no CSRF | `UpdateServer` (SHTTPD 1.42) | Dynamically confirmed | Demonstrated: unauthenticated reads; state-changing handlers statically supported. | F1, F4, F39 |
| SBX-2026-04 | Shared default WPA2 PSK removes the only access barrier | hostapd / `CPAAProxyEx` | Dynamically confirmed; Statically confirmed | Demonstrated: AP join with the default passphrase. | F2 |
| SBX-2026-05 | Root ADB daemon with authentication disabled by default; access not established | `adbd` | Statically confirmed; dynamic access not established | Demonstrated: root daemon and default-off auth in the binary. Not demonstrated: host access. | F16, F33, F34, F35, F40 |
| SBX-2026-06 | Long-lived AirPlay and Bluetooth pairing secrets in cleartext on writable UDISK | Keychain, `feasycom/*.tlv` | Statically confirmed (key material); Hypothesis (abuse) | Demonstrated: key material present. Inferred: impersonation/MITM. | F18, F19, F27, F8 |
| SBX-2026-07 | No verified boot; unsigned modules loadable from a writable overlay | U-Boot / eGON.BT0 / `awbase.ko` / overlay | Statically confirmed; persistence untested | Demonstrated: no verify/secure, unsigned modules. Inferred: persistence chain. | F23, F30, F37, F38; F20/F24 supporting |
| SBX-2026-08 | Unhardened kernel and exposed introspection interfaces | Linux 5.4.220 | Statically confirmed | Demonstrated: config and interfaces. No standalone kernel exploit demonstrated. | F21, F22, F10 |
| SBX-2026-09 | Log bundle exposes PSK, network identifiers and phone data | `UpdateServer` `getlogs`; `app.log`/`bt.log` | Dynamically confirmed; Statically confirmed | Demonstrated: log bundle and contents. Vendor retention unknown. | F4, F8, F25, F31 |
| SBX-2026-10 | Outdated components with version-in-range CVEs and missing exploit mitigations | SHTTPD, Mongoose, protobuf, BTstack, AirPlay SDK, BusyBox, glibc | Statically supported, not dynamically validated | Demonstrated: versions and hardening. Not demonstrated: exploitability. | F9, F28, F29, F10 |
| SBX-2026-11 | Hardcoded Bluetooth/licensing AES keys and predictable local PIN | `blueware` / `CPAAProxyEx` | Statically confirmed (keys); Hypothesis (PIN and send) | Demonstrated: static keys. Inferred: clone/auth abuse. | F15, F7, F14 |
| SBX-2026-12 | mDNS advertisement discloses services and identifying TXT keys | `mdnsd` / `CPAAProxyEx` | Statically confirmed (keys); Hypothesis (values) | Demonstrated: service/TXT key strings. Inferred: value disclosure. | F13 |

### 11.1 Legacy evidence identifiers

The original internal evidence table used `E1–E35`. Those IDs are retained here as a cross-reference so that earlier notes and evidence packages remain traceable. `E*` IDs are evidence topics, not severity ratings.

| Legacy E ID | Evidence topic | Related public finding |
|---|---|---|
| E1 | Unauthenticated API, CORS `*` | SBX-2026-03 |
| E2 | Default AP passphrase in log/config | SBX-2026-04 |
| E3 | Unsigned update strings | SBX-2026-02 |
| E4 | Log tar written to web root | SBX-2026-09 |
| E5 | `getlogs` root command execution markers | SBX-2026-01 |
| E6 | Activation JSON and endpoints | Supporting evidence; activation not exercised |
| E7 | Bluetooth auth endpoint and static keys | SBX-2026-11 |
| E8 | mDNS service/TXT key strings | SBX-2026-12 |
| E9/E10 | Outdated components and ELF hardening | SBX-2026-10 |
| E11 | No backdoor found in app partition (negative) | Supporting negative |
| E12 | Phone identifiers in logs/config | SBX-2026-06 / SBX-2026-09 |
| E13/E27/E28/E29/E32 | ADB root daemon, default auth-off, runtime negative | SBX-2026-05 |
| E14 | Recovery `UpdateServer` byte-identical | SBX-2026-02 |
| E15 | AirPlay Ed25519 private seed in clear | SBX-2026-06 |
| E16 | Bluetooth link key and bond cache | SBX-2026-06 |
| E17 | Root DES hash and inferred PIN | SBX-2026-11 (PIN); root hash supporting |
| E18/E19 | Kernel config and introspection interfaces | SBX-2026-08 |
| E20 | Unsigned modules loaded from writable overlay | SBX-2026-07 |
| E21/E24 | Console shell config and rootfs components | Supporting evidence |
| E22 | `private.bin` structure | Supporting evidence |
| E23 | Writable UDISK without integrity | SBX-2026-06 |
| E25 | Persistence paths | SBX-2026-07 |
| E26 | `app.log` identifier counts | SBX-2026-09 |
| E30/E33 | U-Boot environment and eGON.BT0 strings | SBX-2026-07 |
| E31 | Runtime listeners | Supporting evidence |
| E34/E35 | Negative traffic windows (idle and reboot) | Supporting negative |

## 12. Unknowns

The following questions remain open and are not resolved by the available evidence:

1. **`private.bin` purpose.** Key, seed, digest or ciphertext; whether it is encrypted at all; its provisioning source.
2. **AirPlay SDK patch status.** Exact SDK build and whether CVE-2025-24132 / CVE-2025-30422 are fixed.
3. **BTstack upstream base and backports.** Whether the 2026 AVRCP/A2DP fixes are present in `ZA_NAS_BT01 V2.7.2`.
4. **hostapd/wpa_supplicant snapshot.** `2.10-devel` does not identify the commit or patch level.
5. **adbd AOSP baseline.** No version string; runtime `ADB_AUTH_ENABLE` was never captured (the `/proc/<pid>/environ` fetch returned 404).
6. **Kernel patch level.** `5.4.220` may hide vendor cherry-picks; no per-CVE backport audit.
7. **Bootloader signature verification.** No signature check was found in strings, but an off-string check was not exhaustively disproven.
8. **`updateboxsettings` sanitization.** Whether INI/newline injection is possible.
9. **`factoryreset` scope.** Whether it is limited to `/mnt/UDISK`.
10. **FEL/fastboot/recovery accessibility.** Present in strings/environment; not exercised.
11. **Serial console reachability.** `console=` is empty; `/dev/console` shell is configured but physical reachability is unverified.
12. **Activation on a genuinely unlicensed unit.** Not tested.
13. **Vendor server ownership and retention.** Who controls the endpoints, how long logs/vehicle data are retained, and whether the real HTTP path is interceptable.
14. **rtl8733bs CVE applicability.** No specific public CVE found for this out-of-tree driver.
15. **AIC8800/ATBM drivers.** Declared in the kernel config but absent from the extracted tree; location unknown.
16. **mDNS runtime values.** Instance name, hostname and TXT values were not observed.
17. **On-device file ownership and modes.** The extracted copies are `0644`; the mode-preserving listing shows no SUID/SGID, but UID/GID and unlisted directories are unknown.
18. **AirPlay/HomeKit identity reuse.** Whether the same Ed25519 identity is used by the HomeKit path, and whether factory reset deletes it.
19. **`SMER`/`SMIR` and the two non-confirmed 16-byte BT values.** Purpose and relationship to the confirmed link key.
20. **The JSON BT auth envelope.** Whether it is dead code, sent by another path, or a leftover; the HTTP send was not observed.

## 13. Accuracy notes

- The confirmed command injection is local/adjacent. It requires joining the AP with the product-wide default passphrase. No Internet-facing exposure was found.
- Firmware replacement is statically supported; the final flash was not executed. Do not describe the device as having been persistently compromised.
- ADB root access was not established. The daemon runs as root and authentication is disabled by default in the binary, but USB enumeration failed and port 5037 was closed.
- No autonomous external traffic was observed in two windows. The unit was already licensed; activation was not exercised. This is not proof that the device never contacts the vendor.
- The root password hash was not cracked and is not reproduced. The console shell does not use it.
- `private.bin` is not confirmed encrypted. Treat it as sensitive but do not assert a format.
- mDNS TXT values were not observed. Say "may expose", not "leaks".
- The three 16-byte BT key values are distinct from the separate `SMER`/`SMIR` values.
- The app partition contains no OpenSSL and no BusyBox. OpenSSL is also absent from the rootfs; BusyBox 1.33.2 is present in the rootfs.
- The kernel was fully decompressed and its IKCONFIG read; do not repeat the stale "not fully decompressed" claim.
- The rootfs build date is 2025-08-29; the kernel/clock date is 2025-09-09. `rc.final` forces the clock on every boot.
- The device has nine MTD partitions including `mtd0`; the kernel `partitions=` list starts at `mtd1`.
- `checkapp.sh` is a one-shot 5-second check, not a watchdog.
