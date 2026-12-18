# Network analysis — SmartBox HW501

Scope: network identity, listeners, HTTP surface, mDNS, external endpoints, and dynamic traffic observations for the SmartBox HW501 wireless CarPlay/Android Auto adapter.

Firmware analysed: app OTA v126 (`20250630126`), rootfs vendor build `tina.masnuo.20250829.041049`, Linux 5.4.220. Findings use the public IDs `SBX-2026-01` … `SBX-2026-12`; legacy `F*` and `E*` references from the working audit are preserved in parentheses. Finding records are in [`../data/findings.csv`](../data/findings.csv); framework references are in [`../data/references.csv`](../data/references.csv).

Related documents: [Device overview](device-overview.md), [Architecture](architecture.md), [Firmware analysis](firmware-analysis.md), [Privacy assessment](privacy-assessment.md), [Threat model](threat-model.md), [Limitations](limitations.md).

## Status vocabulary

| Label | Meaning in this document |
|---|---|
| **Dynamically confirmed** | Observed on the device at runtime. |
| **Statically confirmed** | Established from extracted firmware, binaries, scripts or configuration. |
| **Statically supported, not dynamically validated** | The code or configuration indicates the behaviour, but no runtime observation proves it. |
| **Hypothesis** | A reasoned inference that has not been demonstrated. |
| **Negative** | A test looked for the behaviour and did not find it. |
| **False positive/withdrawn** | Considered during the audit and rejected or withdrawn. |

A statement may combine labels when different parts have different evidence levels. Absence of evidence in a short capture is recorded as **Negative** for that window only, not as proof of absence in all conditions.

---

## 1. Device network identity

The adapter creates its own Wi-Fi access point. It is not a client of the user's home network in the observed configuration.

| Property | Value | Status |
|---|---|---|
| SSID | `smartBox-32B0` | Dynamically confirmed |
| SSID template | `carplay_037b`, replaced at runtime with the device name from `/mnt/UDISK/boxsettings.ini` | Statically confirmed |
| Band / channel | 5 GHz, channel 36 | Statically confirmed; AP operation observed at runtime |
| AP address | `192.168.5.1/24` | Dynamically confirmed |
| Security | WPA2-PSK, `wpa=2`, `wpa_key_mgmt=WPA-PSK`, `rsn_pairwise=CCMP`, `auth_algs=1` | Statically confirmed |
| PSK | Factory-default 8-digit numeric passphrase, hard-coded in `hostapd.conf` and in `CPAAProxyEx` | Dynamically confirmed; Statically confirmed (F2; SBX-2026-04) |
| DHCP | `udhcpd` serves `192.168.5.100–200`, DNS `192.168.5.1` | Statically confirmed; DHCP replies observed at runtime |
| Hostapd version | 2.10-devel | Statically confirmed |
| Recovery AP | `checkapp.sh` starts hostapd with the same configuration and the same default PSK | Statically confirmed (F17) |

Nuance: `hostapd.conf` also contains `wpa_pairwise=TKIP` alongside `rsn_pairwise=CCMP`. Because `wpa=2` restricts the AP to WPA2, this does not by itself enable WPA1; it is noted only because the configuration is less strict than a CCMP-only setup.

The PSK is a product-wide default, not a per-device secret. It is also printed in `app.log` (37 occurrences in the analysed log), which means anyone who obtains the log bundle learns the key needed to join the AP. The key is the only access barrier in front of the unauthenticated HTTP API described in Section 3.

---

## 2. Runtime listeners

Listener state was captured with `netstat` on the live device.

| Bind | Transport | Process | Function | Exposure | Status |
|---|---|---|---|---|---|
| `0.0.0.0:80` | TCP | `UpdateServer` | Configuration/OTA/log HTTP server (SHTTPD 1.42) | AP clients | Dynamically confirmed (E31; F39) |
| `0.0.0.0:<dynamic>` and `:::<dynamic>` | TCP | `CPAAProxyEx` | Main application service; 39801 in the 2026-11-28 audit, 34509 in the 2026-12-06 validation; protocol and purpose not established | AP clients | Dynamically confirmed |
| `127.0.0.1:5354` | local socket | `mdnsd` | Loopback socket of the mDNS responder; the multicast service uses UDP 5353 | Loopback only | Dynamically confirmed |
| `192.168.5.1:67` | UDP | `udhcpd` | DHCP server for AP clients | AP clients | Dynamically confirmed by DHCP replies in the reboot capture |
| `0.0.0.0:5037` | TCP | `adbd` | ADB smartsocket, bound to all interfaces in the binary | Would be AP clients if listening | **Negative** at runtime: port 5037 was not listening (E29; F35) |
| `0.0.0.0:443` | TCP | — | HTTPS | — | **Negative**: 443 closed; only port 80 was open |

Notes:

- The `CPAAProxyEx` port is dynamic: 39801 in the initial audit and 34509 in the 2026-12-06 validation. It is bound on all IPv4 and IPv6 interfaces, but its application protocol was not identified. No client traffic to it was observed in the captures. Treat its purpose as unknown rather than assuming it is an AirPlay or CarPlay control port.
- `mdnsd` is the mDNS responder. The captured listener list shows a loopback-bound socket at `127.0.0.1:5354`; the multicast service itself uses UDP 5353. No mDNS packets originating from the adapter were observed in either capture, so the runtime advertisement behaviour is supported by static strings rather than by captured traffic.
- `adbd` binds `tcp:5037` to `INADDR_ANY` in the binary when it takes the root/non-privilege-drop path, but the port was closed in the running system. In the 2026-12-06 power-adapter boot, `adbd` was not running and `/dev/usb-ffs/adb` was absent; a prior USB-configured boot observed it as PID 226 root. A direct-USB function switch started `adbd` PID 427 root, but the UDC reported `not attached` and the host saw no device. The static bind is not a confirmed remote service.
- No `telnetd`, `sshd`, `dropbear`, reverse-shell listener or `nc -e` service was found in the app partition (F11). This is a scoped negative result for the analysed partition.

---

## 3. HTTP surface

`UpdateServer` is built on SHTTPD 1.42. It is launched by `CPAAProxyEx` with the web root copied into RAM:

```
/tmp/UpdateServer -root /tmp/boxupdate/ -index_files index_cptowlcp.html
```

The server has no authentication mechanism, no session, no cookies, no CSRF token and no Origin/Referer check. API responses carry `Access-Control-Allow-Origin: *`. The service is HTTP only; no TLS backend is linked, and the app and rootfs contain no OpenSSL/libssl/libcrypto.

### 3.1 Handlers

| Method | Path | Parameters / body | Server-side effect | Authentication | Status |
|---|---|---|---|---|---|
| GET | `/getboxinfos` | none | Reads `/tmp/boxinfos.json`; returns hardware type, app/system versions, device name | None | Dynamically confirmed |
| GET | `/getcarlifeinfos` | none | Reads `/tmp/carlifeinfos.json` | None | Dynamically confirmed |
| GET | `/getboxsettings` | none | Reads `/mnt/UDISK/boxsettings.ini` | None | Dynamically confirmed |
| POST | `/updateboxsettings` | Form-encoded settings (`delaystart`, `audiomode`, `enabletips`, `forceshowcarplay`, `compatibilitymode`, `apchannel`, `gpssync`, `ledcolor`, extra keys possible) | Writes `/mnt/UDISK/boxsettings.ini` | None | Statically confirmed; not probed live |
| POST | `/getupdatestatus` | Empty | Reads in-flight update state | None | Dynamically confirmed (`{}` when idle) |
| POST | `/uploadappdatas` | JSON with base64 `data`, `version`, `pos`, `count`, `datasize` | Decodes and appends a chunk to `/tmp/appupdate/appupdate.tar` | None | Statically supported, not dynamically validated |
| POST | `/requestupdate` | Empty | `tar -xvf` staged archive, MD5 check, unmount `/mnt/app`, `dd` to `/dev/by-name/app` | None | Statically confirmed; final flash **not executed** |
| POST | `/getlogs` | JSON `datetime`, optional `carbrand`, `carmodel`, `carmakeyear`, `carproblem` | Copies logs, appends client fields, builds log tar in the served web root | None | Dynamically confirmed (F5; SBX-2026-01) |
| POST | `/factoryreset` | Empty | `rm -rf /mnt/UDISK/*` | None | Statically supported, not dynamically validated |
| POST | `/setupp2p` | Empty | Kills hostapd/wpa_supplicant, starts Wi-Fi P2P, sets `wlan0` to `169.254.0.1` | None | Statically supported, not dynamically validated |

Read-only handlers: `getboxinfos`, `getcarlifeinfos`, `getboxsettings`, `getupdatestatus`. State-changing handlers: `updateboxsettings`, `uploadappdatas`, `requestupdate`, `getlogs`, `factoryreset`, `setupp2p`.

### 3.2 Authentication and cross-origin behaviour

- No login or authorization handler exists in the binary. SHTTPD's htpasswd/protect support is compiled in but not enabled at launch, and no `.htpasswd` file exists in either web copy.
- No `Set-Cookie` header was observed; the API is stateless.
- The UI uses jQuery `$.post` with the default `application/x-www-form-urlencoded` content type. That is a CORS "simple request" and does not trigger a preflight.
- Because responses carry `Access-Control-Allow-Origin: *`, a page loaded on any device joined to the AP can read API responses. Combined with the absence of CSRF protection, state-changing handlers are reachable from such a page.

Whether each handler enforces its HTTP method was not tested. If a state-changing handler accepts GET, the cross-site surface widens (for example an image request). This remains a **Hypothesis**.

### 3.3 Static content and error behaviour

| Path | Result | Status |
|---|---|---|
| `/`, `/index_cptowlcp.html`, `/index_cptowlcp_en.html` | 200 | Dynamically confirmed |
| `/js/`, `/css/` | 200 directory listing | Dynamically confirmed |
| `/js/*.js`, `/css/*.css` | 200 (jQuery 2.0.0, weui.js 1.2.1) | Dynamically confirmed |
| Log bundle returned by `getlogs` | 200; tar written into the web root | Dynamically confirmed (F4) |
| `/logs/`, `/cgi-bin/`, `/api/`, `/ota/`, `/update/`, `/index.html`, `/version.json` | 404 | Dynamically confirmed |
| Path traversal (`/../../etc/passwd`) | 404 | Dynamically confirmed (blocked) |

The earlier live probe reported a log bundle of 305,152 bytes. The archive exists in the project-root evidence directory (`artifacts/device/logs-20261128-120430/logs.tar`, with `dl.bin` as the same content); it is not republished because it contains the AP passphrase, network identifiers, and phone data. Its size and contents are verifiable in the private workspace. The bundle contains `app.log`, `dmesg.log` and `bt.log`.

### 3.4 Confirmed command injection

`/getlogs` reflects the client-supplied `datetime` into the filename of a shell command executed through `system()`:

```
tar -cvf "<webroot>/applogs-%s-%s-%s-%s.tar" -C /tmp/logs .
```

A `datetime` value containing shell command substitution was executed by the server. Two benign markers were written into the served web root and retrieved with HTTP 200. A second payload caused `/proc/self/status` to be written into the web root; it reported `Uid: 0 0 0 0` and `Gid: 0 0 0 0`, with full capability sets. The markers and generated tar files were removed afterwards, and no firmware or settings were modified.

This is **Dynamically confirmed** as root command execution on the adapter (SBX-2026-01; F5; E5).

Scope: the attacker must first associate with the AP. The listener is on the AP interface and no port-forward or NAT exposure was found. This is a **local/adjacent** vulnerability, not an Internet-remote one.

---

**2026-12-06 validation.** Read handlers returned 200 with `Access-Control-Allow-Origin: *`. `OPTIONS` returned HTTP 501 on the read handlers and on `updateboxsettings`, `requestupdate`, `uploadappdatas`, and `setupp2p`; a preflight `OPTIONS` with `Origin` and `Access-Control-Request-Method` did not return an ACAO header. No state-changing handler was called. See `E-024`.

## 4. mDNS

`mdnsd` is Apple's open-source mDNSResponder, an Engineering Build dated April 2025. The CarPlay/AirPlay stack registers and browses services through the Bonjour/DNS-SD API. All entries below are strings found in `CPAAProxyEx`, `libAirPlay.so` and `libCoreUtils.so`; runtime TXT values were not observed.

### 4.1 Service types

| Type | Role | Status |
|---|---|---|
| `_carplay-ctrl._tcp` | CarPlay control service, advertised | Statically confirmed |
| `_airplay._tcp` | AirPlay receiver service, advertised | Statically confirmed |
| `_raop._tcp` | Remote Audio Output Protocol, browsed | Statically confirmed |
| `_mfi-config._tcp` | MFi configuration, browsed | Statically confirmed |
| `_hap._tcp` | HomeKit accessory protocol, browsed | Statically confirmed |
| `_airport._tcp` | AirPort utility discovery, browsed | Statically confirmed |
| `_http._tcp` | Generic HTTP service, browsed | Statically confirmed |
| `_services._dns-sd._udp` | DNS-SD service enumeration, mdnsd built-in | Statically confirmed |
| `_sleep-proxy._udp`, `_ubd._tcp` | mdnsd built-in meta-services | Statically confirmed |

### 4.2 TXT keys

`CPAAProxyEx` contains the keys `model`, `deviceID`, `serial_number`, `features`, `srcvers`, `protovers`, `manufacturer`, `statusFlags`, `name` and `extendedFeatures`. `libAirPlay.so` contains `deviceid`, `features`, `flags`, `protovers` and `srcvers`.

The presence of a `serial_number` key does not prove that the device serial is placed in the TXT record. The code that reads the SoC serial exists, but the value population path was not observed. The correct statement is: mDNS **may** expose model, capability, device identifier and potentially serial information to any host on the link; the actual values were not captured.

The advertised host name is the system hostname plus `.local`. The service instance name and the exact TXT values were not observed. The `smartBox-32B0` name is confirmed for the Bluetooth and AP layers, but whether it is used verbatim as the mDNS instance name is unconfirmed.

### 4.3 Exposure model

mDNS is unauthenticated link-local multicast. Any host on the same LAN or AP can query `_services._dns-sd._udp.local`, enumerate registered service types, then query each type for instance names, SRV targets, addresses and TXT records. This is normal DNS-SD behaviour, but it makes the adapter easy to fingerprint and identifies it as a CarPlay/AirPlay target. The advertised CarPlay capability is intentional; the privacy issue is the additional identifying metadata.

Status: service and TXT **keys** are statically confirmed; actual advertisement values and runtime mDNS packets are **not dynamically validated** (SBX-2026-12; F13). A targeted query on 2026-12-06 timed out, and a broad browse saw only the host's own KDE Connect advertisement and unrelated wired-network devices; no adapter response was observed (`E-025`). This negative result does not prove the adapter never advertises.

---

## 5. External endpoints

All external endpoints are static IP literals in the firmware. None was observed being contacted in the two dynamic capture windows.

| Endpoint | Protocol | Path / purpose | Data | Initiator | Status |
|---|---|---|---|---|---|
| `43.138.184.52:80` | HTTP | `/index.php?fun=lastversion`, `/index.php?fun=appdatas`, `/appupdate/hw501_historyversion.json` | Hardware type, version, base64 firmware chunks | Browser JavaScript in the configuration UI | Statically confirmed; not observed |
| `43.138.184.52:80` | HTTP PUT | `/upload_logs/hw501/<logsurl>` | Log tar plus vehicle brand/model/year/problem | Browser JavaScript, after a user action | Statically supported, not dynamically validated |
| `124.222.149.224:80` | HTTP | `/act.php?fun=timestamp`, `/act.php?fun=activation`, `/act.php?fun=actstatus` | JSON with `sign`, `hwtype`, `timestamp`, `cpuid`, `mfiid`, `osinfo`; `osinfo` is the output of `cat /proc/version` | Device (`CPAAProxyEx`) | Statically confirmed; not exercised |
| `49.234.37.233:8000` | HTTP | `/auth_request` | JSON with `user_name`, `user_passkey`, `bt_mac`, `wifi_mac`, `cpu_id`, `flash_id`, `sn_id`, `other_id`, `random_id`; AES-128-ECB envelope with hard-coded keys | Device (`blueware`) | **Hypothesis** for transmission: code exists, send not demonstrated |

Related network configuration:

- The device's `/etc/resolv.conf` uses `114.114.114.114` and `8.8.8.8`. DNS was forwarded correctly through the test NAT. These are resolver addresses, not vendor endpoints.
- No hostnames are used for the three vendor services; all are IP literals.
- No TLS is used. `UpdateServer` has no TLS backend and the rootfs contains no OpenSSL/libssl/libcrypto.
- `wget` is not present as a BusyBox applet, and `curl`/`nc` were not found in the standard paths during the dynamic test. This limited the test's ability to generate an external HTTP request from the adapter; it is not evidence that the application cannot make one.

Test/development strings such as `10.0.20.1`, `httpbin.org`, `www.apple.com`, `libusb.info`, `videolan.org` and an example URL with embedded credentials are **False positive/withdrawn** as device endpoints. They are library or development artefacts.

### 5.1 Browser-driven versus device-initiated

| Flow | Initiator | Transport | Observed in captures? |
|---|---|---|---|
| OTA version check and firmware chunk download | Browser UI on a client joined to the AP | Plain HTTP to `43.138.184.52` | No |
| Log upload to vendor | Browser UI, after the user submits the log form | Plain HTTP PUT to `43.138.184.52` | No |
| Device activation / licence check | Device (`CPAAProxyEx`) | Plain HTTP to `124.222.149.224` | No; unit already licensed |
| Bluetooth module authentication | Device (`blueware`) | Plain HTTP to `49.234.37.233:8000` | No; JSON dispatch not demonstrated |
| Local configuration and log retrieval | Any AP client | HTTP to `192.168.5.1:80` | Yes |
| mDNS advertisement | Device | Link-local multicast | No mDNS from the adapter observed |

The distinction matters. The OTA download and the log upload are performed by the browser, not by a device-side updater. The device itself was not observed making external requests. Activation is device-to-server by design, but it was not triggered because the test unit was already activated.

---

## 6. Network topology

Solid lines are paths confirmed by runtime observation or by both static code and a running service. Dashed lines are paths that exist in code or configuration but were not observed operating.

```mermaid
flowchart LR
  subgraph AP["Wi-Fi AP smartBox-32B0, 5 GHz channel 36, WPA2-PSK"]
    IF["wlan0 192.168.5.1/24"]
    US["UpdateServer :80"]
    CP["CPAAProxyEx :dynamic"]
    MD["mdnsd 127.0.0.1:5354"]
    DH["udhcpd :67"]
    AD["adbd root, :5037 closed"]
  end
  CL["AP client 192.168.5.100-200"]
  CL -->|"HTTP :80, no authentication"| US
  CL -->|"TCP :dynamic, purpose unknown"| CP
  CL -->|"DHCP"| DH
  CL -.->|"mDNS queries, not observed from adapter"| IF
  HOST["USB host"] -.->|"ADB gadget 18d1:4ee1, not enumerated"| AD
  US --> IF
  CP --> IF
  MD --> IF
```

The AP is the only IP network entry point found. No separate management interface was found, and there was no port-forward or NAT exposure in the tested configuration.

---

## 7. External communications

```mermaid
flowchart LR
  UI["Browser UI on AP client"]
  DEV["Adapter"]
  OTA["43.138.184.52:80<br/>OTA and log upload"]
  ACT["124.222.149.224:80<br/>activation and licence"]
  BTA["49.234.37.233:8000<br/>Bluetooth auth"]
  UI -.->|"GET metadata and chunks; plain HTTP; not observed"| OTA
  UI -.->|"PUT log tar; built in UI, not observed"| OTA
  DEV -.->|"activation JSON; not exercised"| ACT
  DEV -.->|"JSON built; send not demonstrated"| BTA
```

Legend: all external paths are dashed because none was observed in the two capture windows. The initiator and code path for each are identified statically. The local API path, which was observed, is shown in the topology diagram above. No autonomous device-originated external traffic was observed in either capture window.

---

## 8. Dynamic traffic observations

Two captures were made on 2026-11-28. In both, the test host joined the adapter's AP with a second interface providing Internet access, enabled IPv4 forwarding and NAT, and added a default route on the adapter through the host. The host and device addresses and the capture files are not reproduced here.

### 8.1 Capture summary

| Test | Setup | Duration / packets | Adapter-originated external traffic | Other observed traffic | Status |
|---|---|---|---|---|---|
| Idle capture | AP-side capture with NAT to the Internet; adapter idle and already licensed | 240 s; 109 packets; 0 dropped | **None** to `43.138.184.52`, `124.222.149.224`, `49.234.37.233` or any other external host | Local HTTP host↔adapter on `192.168.5.1:80`; ARP; tester-generated `ping 8.8.8.8` and a DNS PTR query via `114.114.114.114` (NXDOMAIN); host-originated mDNS/ICMPv6 | **Negative** for autonomous external traffic (F41; E34) |
| Reboot capture | Same setup; capture started before an authorised reboot triggered through the confirmed `getlogs` path | 188 packets; 0 dropped | **None**; no packet from `192.168.5.1` outside `192.168.5.0/24` | DHCP replies from `192.168.5.1:67` and ARP only | **Negative** for autonomous external traffic (F42; E35) |

Reboot details: `/proc/uptime` after reconnection was 20.40 s, confirming the reboot. The last-boot log shows `check license status:1` at 1.833 s, expected `netlink`/`bw_serial` errors, and `startBTConnect 2250`; it contains no activation, HTTP or OTA line. The adapter clock remained at the forced 2025-09-09 value and was not synchronised.

### 8.2 Interpretation

1. In the observed idle and boot windows, the adapter did not contact the vendor, perform an OTA check, send telemetry or request a new activation. This is a **Negative** result for those windows.
2. The unit was already activated (`check license status:1`). Activation at boot on an unlicensed unit was therefore not exercised. The absence of activation traffic here does not describe what an unlicensed unit would do.
3. An OTA check is initiated by the browser UI, not by a device-side poller. No update was performed, so the OTA path was not observed either.
4. The default route on the adapter was added about 16 s after reboot. Attempts before that point could not have reached the Internet. However, the boot log shows no activation attempt, so the result is internally consistent.
5. The captures contain tester-generated traffic (ICMP and DNS) used only to validate NAT and DNS. They are not evidence of application behaviour.
6. The adapter's own external behaviour may differ during first boot, activation, licence expiry, a user-initiated update, or after a firmware change. None of those states was tested.

### 8.3 Negative results and limits

Negative results:

- No autonomous external TCP, UDP or HTTP traffic from the adapter in either window.
- No traffic to the three known vendor endpoints.
- No port 443 listener; no TLS on port 80.
- No port 5037 listener.
- No mDNS packets originating from the adapter in either capture.
- No `telnetd`, `sshd`, `dropbear`, reverse shell or `nc -e` in the app partition.
- Directory traversal rejected; `/cgi-bin/`, `/api/`, `/ota/`, `/update/` and `/version.json` return 404.

Limits:

- The idle window was four minutes; the reboot window covered boot plus several minutes. Long-interval heartbeats, daily checks or licence-expiry traffic would not necessarily appear.
- The device was already licensed and idle. A genuine activation test would require an unlicensed unit or licence removal, which was not authorised and was not performed.
- Capture was on the AP-side interface only. Traffic was observed after NAT, and adapter packets were identified by source address; a wired-side capture was not taken.
- The synthetic ICMP and DNS tests validate forwarding and resolution, not application behaviour.
- Runtime mDNS advertisement values were not captured; the mDNS section is static inference plus the standard DNS-SD exposure model.
- The purpose of the `CPAAProxyEx` TCP port (39801 in the initial audit; 34509 in the validation) was not established.
- The Wi-Fi P2P path (`setupp2p`, `169.254.0.1`) was not exercised and was not captured.
- The recovery AP was not captured separately; its server is byte-identical to the normal one, so the same HTTP surface is expected.
- Vendor server ownership, retention, and whether the real-path HTTP channel is interceptable were not verified.
- The exact log bundle size (305,152 bytes) is verifiable from the project-root artifact. An earlier note scoped to `security-audit/` said the archive was missing; that scope was too narrow. The archive is withheld from the public repository.

---

## 9. Conclusions

- The adapter exposes an unauthenticated HTTP configuration and log API on its own AP, plus an unidentified service on a dynamic TCP port (39801/34509). The only access gate is a product-wide default WPA2 PSK.
- The confirmed root command injection in `/getlogs` is reachable by anyone who joins the AP. It is **not** an Internet-remote vulnerability: the listener is on the AP interface and no NAT or port-forward exposure was found.
- OTA and log upload are browser-driven; activation is device-initiated; the Bluetooth authentication POST is built in code but its dispatch was not demonstrated.
- No autonomous external traffic was observed in a 240 s idle capture or across a reboot. The unit was already activated, so activation and OTA flows on an unlicensed unit remain untested.
- mDNS advertises CarPlay/AirPlay services and contains identifying TXT keys, but the actual values were not observed. Claims that the serial number is exposed are not supported by the evidence.
