# Privacy assessment — SmartBox HW501

Scope: personal and device data processed by the SmartBox HW501 wireless CarPlay/Android Auto adapter, based on read-only firmware analysis and the dynamic tests described in the network analysis.

Firmware analysed: app OTA v126 (`20250630126`), rootfs vendor build `tina.masnuo.20250829.041049`, Linux 5.4.220. Findings use the public IDs `SBX-2026-01` … `SBX-2026-12`; legacy `F*` and `E*` references are preserved in parentheses. Finding records are in [`../data/findings.csv`](../data/findings.csv); framework references are in [`../data/references.csv`](../data/references.csv).

Related documents: [Network analysis](network-analysis.md), [Threat model](threat-model.md), [Firmware analysis](firmware-analysis.md), [Limitations](limitations.md).

This document separates three things that are often conflated:

1. **Observed collection and storage** — data seen in the extracted filesystem, runtime logs or live API responses.
2. **Observed local exposure** — data a client on the adapter's own AP can retrieve without authentication.
3. **Inferred transmission** — data that the code or UI would send to a remote server, but which was not observed on the wire.

No telemetry was observed. No phone compromise was demonstrated. The adapter stores identifiers and credentials relating to paired phones; that is not the same as the phone being compromised.

## Status vocabulary

| Label | Meaning in this document |
|---|---|
| **Dynamically confirmed** | Observed on the device at runtime. |
| **Statically confirmed** | Established from extracted firmware, binaries, scripts or configuration. |
| **Statically supported, not dynamically validated** | The code or configuration indicates the behaviour, but no runtime observation proves it. |
| **Hypothesis** | A reasoned inference that has not been demonstrated. |
| **Negative** | A test looked for the behaviour and did not find it. |
| **False positive/withdrawn** | Considered during the audit and rejected or withdrawn. |

---

## 1. Data inventory

The adapter's writable data partition (`/mnt/UDISK`, JFFS2) holds logs, settings, the AirPlay keychain and the Bluetooth pairing cache. No encryption layer or integrity protection was observed on this partition.

| Data element | Examples / format | Where observed | Recipient(s) | Purpose | Privacy risk | Status |
|---|---|---|---|---|---|---|
| Device hardware identifiers | 16-byte chip ID; Bluetooth MAC; hardware type `501`; app, system and Bluetooth versions | `app.log` (chip ID 28 times; BT MAC 56 times), `getboxinfos`, `getboxsettings` | Any AP client; vendor if the user uploads logs | Device identification, support, update selection | High: stable identifiers enable correlation | Dynamically confirmed; Statically confirmed (F31) |
| Network identifiers | AP SSID `smartBox-32B0`; AP BSSID; AP PSK (factory-default 8-digit numeric value) | `app.log` (37 occurrences each), `hostapd.conf`, live API | Any AP client via `getlogs`; vendor if logs are uploaded | Diagnostics and AP setup | High: the PSK grants AP access; SSID/BSSID enable tracking | Dynamically confirmed; Statically confirmed (F2; F31) |
| Phone identifiers | Two Bluetooth device names and two Bluetooth MAC addresses; last Android Auto phone address (`LastAADevAddr`) | `app.log`, `bt.log`, `boxsettings.ini`, `feasycom/*.tlv` | Any AP client via `getlogs`; vendor if logs are uploaded; anyone with root or physical access | Pairing, auto-reconnect, support | High: identifies a personal phone and its connection history | Dynamically confirmed; Statically confirmed (F8; F19) |
| Pairing and link credentials | AirPlay Pairing Identity: 32-byte Ed25519 public key plus 32-byte private seed in clear text, 129-byte plist value; one confirmed 16-byte BR/EDR link key; two further 16-byte bond-key values; two 16-byte `SMER`/`SMIR` values of unknown purpose | `Keychains/default.keychain`, `feasycom/*.tlv`, `bt.log` | Anyone with root, the confirmed RCE, or physical flash access. Transmission not observed | AirPlay/CarPlay pairing and Bluetooth bonding | High: enables impersonation and link-key abuse if extracted | Statically confirmed (key structure); abuse inferred (F18; F19) |
| Log content | `app.log` 283,118 bytes / 4,290 lines / 28 boot sessions; `dmesg.log`; `bt.log`; 168 MAC-like tokens; 37 IPv4 occurrences (all `192.168.5.1`); 28 AUTHREQ entries (2 distinct) | `/mnt/UDISK/logs`, `/tmp/logs`, downloadable tar | Any AP client; vendor if uploaded | Diagnostics and support | High: combines device, network and phone identifiers with connection history | Dynamically confirmed; Statically confirmed (F25; F31) |
| User-entered vehicle data | Vehicle brand, model, model year, problem description | `getlogs` request; appended to `app.log`; reflected in the log tar name and `logsurl` | Any AP client; vendor if uploaded | Support triage | Medium–high: user-supplied, may identify the vehicle or owner when linked to phone data | Statically supported, not dynamically validated; upload not observed (F4) |
| mDNS metadata | TXT keys `model`, `deviceID`, `serial_number`, `features`, `srcvers`, `protovers`, `manufacturer`, `statusFlags`, `name`, `extendedFeatures`; service types for CarPlay/AirPlay | `CPAAProxyEx`, `libAirPlay.so`, `libCoreUtils.so` | Any host on the local link | Service discovery | Low–medium: may expose model and device identifier; values not observed | Statically confirmed (keys); values not observed (F13) |
| Opaque provisioning value | 32 high-entropy bytes followed by `0xFF` filler in the `private` partition | `private.bin` (read-only dump) | Anyone with physical or root access | Unknown | Unknown: could be a key, seed, digest or ciphertext; treat as sensitive | Statically confirmed (structure); purpose unknown (F26) |
| Phone Wi-Fi credentials | Home or hotspot SSID/PSK that a phone might share with the adapter | Not found in the analysed logs by the targeted pattern scan | — | — | — | **Negative** (pattern scan); not proof of absence |
| User account or cloud identity | Login, email, account token | Not found on the device | — | — | — | **Negative** for the analysed partitions |

Notes on the inventory:

- The device identifiers are not all equally identifying. The chip ID, Bluetooth MAC and Wi-Fi BSSID are stable per unit. The hardware type and firmware versions are model-level.
- The phone names and MAC addresses are personal data. One cached name embeds a personal given name. The logs contain 431 occurrences of one phone's Bluetooth address, plus its name, which reveals which phone was paired and the sequence of connection events. Absolute timestamps are unreliable because the device clock is forced at boot.
- The AirPlay keychain value is a complete signing identity, not a generic secret. Its storage location and the inference that it enables receiver impersonation are discussed in the threat model.
- The 16-byte values in the Bluetooth cache are credentials, not identifiers, but they are listed here because they are stored alongside phone names and addresses and are extracted together.
- The `private.bin` value is deliberately not described as encrypted. The evidence shows 32 high-entropy bytes and `0xFF` filler, with no header, IV, tag or length field. Encryption cannot be confirmed.

---

## 2. Data flows

### 2.1 Collection and local storage

- The Bluetooth stack writes pairing records to `/mnt/UDISK/feasycom/` and logs connection events to `app.log` and `bt.log`.
- The application writes device settings and the last Android Auto phone address to `/mnt/UDISK/boxsettings.ini`.
- The AirPlay identity is stored in `/mnt/UDISK/Keychains/default.keychain`.
- The log bundle is assembled on demand in the served web root, not continuously.
- No upload was observed as part of normal pairing or normal driving in the observed configuration.

### 2.2 Local exposure

The local HTTP API has no authentication. Any client that joins the AP can:

- read device information, settings and the last Android Auto phone address;
- call `/getlogs` to generate a log bundle and download it;
- retrieve the bundle from a predictable, timestamp-based URL in the web root.

Because the AP PSK is a product-wide default, "any client that joins the AP" is not a strong restriction. A person within radio range who knows the default can join and retrieve the data.

### 2.3 Remote transmission

Three remote flows are built into the firmware. Their personal-data relevance differs:

| Flow | Data | Personal data? | Observed? | Status |
|---|---|---|---|---|
| Activation to `124.222.149.224` | `sign`, `hwtype`, `timestamp`, `cpuid`, `mfiid`, `osinfo` (`/proc/version`) | Device identifiers, not phone data | No; unit already licensed | Statically confirmed; not exercised |
| OTA metadata and firmware download from `43.138.184.52` | Hardware type, version, firmware chunks | No user data in the request | No update performed | Statically confirmed; not observed |
| Log upload to `43.138.184.52` via browser PUT | Full log tar plus vehicle brand/model/year/problem | Yes: phone name/MAC, AP PSK, device IDs, vehicle details | No upload observed | Statically supported, not dynamically validated |
| Bluetooth authentication to `49.234.37.233:8000` | JSON with `bt_mac` plus unresolved `user_name`, `user_passkey`, `other_id`; `wifi_mac`, `cpu_id`, `flash_id`, `sn_id` are empty stubs in this build | Device identifiers; credential fields unresolved | No HTTP request observed; the dispatched runtime frame is the local AUTHREQ, not the JSON | **Hypothesis** for transmission |

The activation request contains device identifiers and the kernel version string. It does not contain the paired phone's name, address or link key as far as the analysed code shows.

The log upload is the flow with the clearest privacy impact. It is initiated by the user through the web UI, not automatically. However, the UI does not describe the bundle's contents, and the bundle includes the AP PSK, the phone name and MAC, the Bluetooth link key, and device identifiers.

### 2.4 Privacy data-flow diagram

Solid lines are observed flows or observed storage. Dashed lines are code paths that were not observed on the wire.

```mermaid
flowchart LR
  PH["Paired phone"]
  USR["User in web UI"]
  DEV["Adapter"]
  UD[("UDISK<br/>plaintext, writable")]
  ANY["Any client on AP"]
  VEND["Vendor log server<br/>43.138.184.52"]
  ACT["Activation server<br/>124.222.149.224"]
  BTA["Bluetooth auth server<br/>49.234.37.233:8000"]
  LAN["Local link observers"]
  PH -->|"BT name, MAC, link key"| DEV
  USR -.->|"vehicle brand/model/year/problem; not observed"| DEV
  DEV -->|"writes logs, keychain, cache, settings"| UD
  UD -->|"log tar, no authentication"| ANY
  ANY -.->|"browser PUT over plain HTTP, not observed"| VEND
  DEV -.->|"activation JSON, not exercised"| ACT
  DEV -.->|"JSON built, send not demonstrated"| BTA
  DEV -.->|"mDNS TXT, link-local; not observed"| LAN
```

---

## 3. Retention and vendor handling

This is the least evidenced part of the assessment. The device does not contain a privacy notice, consent text, retention period or deletion mechanism that could be identified in the analysed firmware or UI.

| Question | Finding | Status |
|---|---|---|
| Who operates the three vendor servers? | Not established. The servers are IP literals; ownership and jurisdiction were not verified. | Unknown |
| How long are uploaded logs retained? | No retention period, deletion API or server-side policy is visible from the device. | Unknown |
| Is the log upload automatic? | No. It is a browser PUT after a user action in the UI. | Statically supported |
| Does the UI explain what the log bundle contains? | No such explanation was identified in the analysed UI. The form asks for vehicle details but does not disclose PSK, phone name/MAC or link-key content. | Statically supported |
| Is the upload encrypted? | No. It is plain HTTP to an IP literal, with no TLS. | Statically confirmed |
| Is data encrypted at rest on the device? | No encryption layer was observed on UDISK. | Statically confirmed |
| Does factory reset delete the data? | `factoryreset` runs `rm -rf /mnt/UDISK/*`, which would include the keychain and Bluetooth cache. Whether the reset completes and whether it covers every copy was not tested. | Statically supported, not dynamically validated |
| Is there a deletion or access request path? | None observed. | Unknown |

The correct conclusion is that vendor retention and handling are unknown. It would be incorrect to state that the vendor retains data indefinitely, sells it, or shares it; none of those claims is supported by the evidence.

---

## 4. LINDDUN summary

LINDDUN is a privacy threat-modelling framework. The seven categories below are applied to the data flows in this assessment. The table describes how each category applies to the adapter, not a legal finding.

| LINDDUN category | Meaning | How it applies here | Assessment | Status |
|---|---|---|---|---|
| **Linking** | Combining data about a person or device across sources or time | Stable chip ID, Bluetooth MAC, Wi-Fi BSSID and phone MAC appear in the logs; the API also returns the device name and last Android Auto address. The same phone address appears hundreds of times across 28 boot sessions. | High: records are linkable across local and remote copies | Data confirmed; linkage inferred from identifiers |
| **Identifying** | Learning the identity of a person or device | Phone names and MAC addresses are stored in clear text; the device name, model and possibly serial/deviceID are advertised over mDNS. No owner account or real name was found. | Medium–high for the phone; medium for the device | Phone identifiers confirmed; mDNS values not observed |
| **Non-repudiation** | Attributing an action to a party who cannot deny it | Logs record device events, connection times and user-entered vehicle problem text with timestamps. Attribution is to the device, not to a named person. | Low–medium: device-level attribution is possible; user-level attribution is weak | Logs confirmed; attribution inferred |
| **Detecting** | Determining whether a person or device is present or active | The AP beacon, mDNS advertisement and unauthenticated API reveal the adapter's presence and state. Connection logs record which phones connected and in what order. | Medium: presence and pairing history are observable locally | Dynamically confirmed (AP/API); Statically supported, not dynamically validated (mDNS) |
| **Data Disclosure** | Unauthorised exposure of data | Any AP client can download the log bundle. UDISK is plaintext. The vendor upload is plain HTTP. The AP PSK is in the logs, so the log bundle also discloses the key to the AP. | High | Dynamically confirmed (local exposure); Statically supported, not dynamically validated (upload) |
| **Unawareness** | Users are not informed about processing | The UI asks for vehicle details and offers log upload without disclosing that the bundle contains the AP PSK, phone name/MAC, link key and device identifiers. No privacy notice was identified. | High | Statically supported |
| **Non-compliance** | Processing without a valid legal or regulatory basis | No consent record, retention statement or deletion path was observed. Whether GDPR or another regime applies depends on the vendor, the user's location and the actual server-side processing, none of which was verified. | Unknown; requires legal review | Not assessable from the device alone |

The strongest privacy issues are Data Disclosure and Unawareness. Linking and Identifying are driven by the same stable identifiers that make the log bundle useful for support.

---

## 5. Observed versus inferred

| Claim | Evidence level | Notes |
|---|---|---|
| The adapter stores phone names, phone MACs and a Bluetooth link key on UDISK | Dynamically confirmed; Statically confirmed | The UDISK image was dumped read-only and parsed; one 16-byte value matches the runtime `Get Link Key` log line three times. |
| The adapter stores a complete AirPlay Ed25519 private seed in clear text | Statically confirmed | The stored private seed derives the stored public key; the value is not reproduced. |
| Any AP client can download the log bundle without authentication | Dynamically confirmed | The bundle is written into the served web root and returned by `getlogs`. |
| The log bundle contains the AP PSK, SSID/BSSID, chip ID and phone name/MAC | Dynamically confirmed; Statically confirmed | Counts were re-verified in the extracted log; raw values are not reproduced. |
| The user's vehicle details are included in the log bundle | Statically supported, not dynamically validated | The fields are appended to the log and reflected in the tar name; an actual upload was not performed. |
| The browser uploads the log bundle to `43.138.184.52` | Statically supported, not dynamically validated | The UI code performs the PUT; no upload was observed. |
| Activation sends device identifiers to `124.222.149.224` | Statically confirmed; not exercised | The unit was already licensed. |
| The Bluetooth authentication JSON is sent to `49.234.37.233:8000` | **Hypothesis** | The JSON builder and HTTP client exist; the dispatched runtime frame is the local AUTHREQ and no HTTP request was observed. |
| The adapter sends telemetry or heartbeats | **Negative** in two windows | 240 s idle capture and a reboot capture showed no autonomous external traffic. This does not prove absence in all states. |
| The phone's Wi-Fi credentials are logged | **Negative** (pattern scan) | The Android Auto `WifiCredentials` strings exist, but no home SSID/PSK was found by the targeted scan. This is absence of evidence for the patterns checked. |
| The phone is compromised | Not demonstrated | The findings concern data stored on the adapter. No phone compromise was shown. |

---

## 6. User advice

These are practical, evidence-based measures. They do not require modifying the device.

1. **Treat the adapter's AP as public.** The WPA2 key is a product-wide default and is printed in the logs. Anyone in radio range who knows the default can join and read the unauthenticated API.
2. **Isolate the adapter.** If the AP cannot be disabled or its key changed, do not leave the adapter powered in untrusted locations. The analysed UI did not expose a PSK change option, so network isolation is the practical control.
3. **Avoid the log-upload feature unless it is necessary.** Assume the bundle contains the AP PSK, the phone name and MAC, the Bluetooth link key, device identifiers and the vehicle details you enter. The UI does not disclose this.
4. **Do not treat the log bundle as harmless diagnostics.** It is sufficient to join the AP and to identify the paired phone.
5. **Before resale or disposal, perform a factory reset and verify it.** The reset path is statically reported to delete `/mnt/UDISK/*`, which includes the keychain and Bluetooth cache, but deletion of those files was not verified at runtime. Remove the phone pairing from the phone as well.
6. **Treat physical access as full data access.** UDISK is plaintext and writable; anyone with the device or a flash reader can extract the AirPlay identity and Bluetooth link keys.
7. **Use a trusted network for updates.** Firmware updates are not signed and the OTA channel is plain HTTP. An on-path attacker or a compromised server can serve arbitrary firmware.
8. **Ask the vendor for its retention and deletion policy.** No such policy was observable from the device. If the adapter is used with a personal phone, ask what the log upload contains and how long it is kept.
9. **Consider a dedicated phone or vehicle profile.** Pairing a personal phone stores its name and address on the adapter and in logs that can be downloaded by anyone on the AP.

---

## 7. Limits

- No vendor server, backend or database was inspected. Retention, access control and onward sharing are unknown.
- No phone app, phone OS or CarPlay/Android Auto stack on the phone was analysed.
- No log upload was performed; the transmission path is inferred from the UI code.
- No activation was performed on an unlicensed unit.
- The log-content scan is pattern-based. The absence of a home Wi-Fi SSID/PSK in the logs is not proof that no such value exists in another format or another file.
- The device clock is forced to a fixed date at boot, so log timestamps show sequence and boot sessions but are not reliable absolute times.
- Raw identifiers and secrets were intentionally not reproduced. Counts, lengths and structures are reported instead.
- The legal analysis is out of scope. LINDDUN categories indicate privacy risk, not a finding of legal non-compliance.
