# SBX-2026-12 — mDNS advertisement discloses services and identifying TXT keys

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-12` |
| Title | mDNS advertisement discloses services and identifying TXT keys |
| Qualitative severity | `Low` |
| CVSS v4.0 | **Not scored.** The TXT values were not observed. The disclosure is a capability, not a confirmed leak. See [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md). |
| Validation status | `Statically inferred; TXT values not observed` |
| Confidence | `Low` |
| Component | `mdnsd / CPAAProxyEx` |
| Affected version | `app v126 / 20250630126` |
| First seen | `2026-11-28` |
| CWE | Primary `CWE-200`; secondary `CWE-359` |
| EMB3D threats (TID) | `TID-310 (candidate; no direct mapping)` |
| EMB3D properties (PID) | `PID-41, PID-33` |
| EMB3D mitigations (MID) | `MID-016, MID-079, MID-083, MID-018` |
| ISTG tests | `ISTG-WRLS-INFO-001, ISTG-WRLS-INFO-002, ISTG-WRLS-INFO-003` |
| LINDDUN | `Detecting, Identifying` |
| Legacy references | `F13` |
| Supporting evidence IDs | E8 |
| Public report | `findings/SBX-2026-12-mdns-disclosure.md` |

## 2. Plain-English summary

The adapter runs Apple's mDNSResponder (`mdnsd`, Engineering Build 2025-04-06)
and uses the Bonjour/DNS-SD API from `CPAAProxyEx` and the AirPlay libraries.
The binaries contain the names of the services the device advertises or
browses, and the keys of the TXT records that can carry device metadata. The
service types include `_carplay-ctrl._tcp`, `_airplay._tcp`, `_raop._tcp`,
`_mfi-config._tcp`, `_hap._tcp`, `_airport._tcp`, and `_http._tcp`. The TXT keys
include `serial_number`, `deviceID`, `model`, `features`, `srcvers`,
`protovers`, `manufacturer`, `statusFlags`, and `name`.

mDNS is unauthenticated link-local multicast. Any host on the same link can ask
the device to enumerate its services and can query the TXT records. If the
device populates the identifying keys, a local observer may learn the model,
the device identifier, capability and version information, and potentially the
serial number.

The important limit is that the TXT **keys** were found in the binary, but the
runtime **values** were not observed. No mDNS packets originating from the
adapter were captured. The correct statement is that mDNS **may** expose this
metadata; the evidence does not establish that any specific identifier or serial
number is advertised. This is a low-severity information-disclosure finding.

## 3. Why this matters

- **Fingerprinting and targeting.** The service types identify the adapter as a
  CarPlay/AirPlay target. The TXT metadata, if populated, can distinguish the
  model, software version, capabilities, and possibly a unique identifier.
- **The advertisement is partly intentional.** CarPlay/AirPlay discovery needs
  mDNS, so the service types themselves are expected. The privacy question is
  whether the additional identifying TXT fields are necessary.
- **The exposure is local.** mDNS is link-local; it is not an Internet-facing
  service. The threat model is another host on the adapter's AP or on the same
  LAN segment, not a remote attacker.
- **The evidence is static.** The finding records a capability and a
  data-minimisation concern. It does not prove that a serial number, MAC, or
  other identifier is actually advertised.

## 4. Technical root cause

`mdnsd` is a generic Apple mDNSResponder. It implements DNS-SD, including the
`_services._dns-sd._udp` meta-service that lets a client enumerate registered
service types. The CarPlay/AirPlay stack in `CPAAProxyEx`, `libAirPlay.so`, and
`libCoreUtils.so` uses `DNSServiceRegister`, `TXTRecordSetValue`, and
`DNSServiceUpdateRecord` to register or browse services and to set TXT records.

The following service-type strings are present:

| Service type | Role | Evidence | Status |
|---|---|---|---|
| `_carplay-ctrl._tcp` | CarPlay control service | `CPAAProxyEx`, `libAirPlay.so` | Static string |
| `_airplay._tcp` | AirPlay receiver service | `CPAAProxyEx`, `libAirPlay.so` | Static string |
| `_raop._tcp` | Remote Audio Output Protocol | `libCoreUtils.so` | Static string (browse) |
| `_mfi-config._tcp` | MFi configuration | `libCoreUtils.so` | Static string (browse) |
| `_hap._tcp` | HomeKit accessory protocol | `libCoreUtils.so` | Static string (browse) |
| `_airport._tcp` | AirPort utility discovery | `libCoreUtils.so` | Static string (browse) |
| `_http._tcp` | Generic HTTP service | `libCoreUtils.so` | Static string (browse) |
| `_services._dns-sd._udp` | DNS-SD service enumeration | `mdnsd` | Static string (built-in) |
| `_sleep-proxy._udp`, `_ubd._tcp` | mDNSResponder meta-services | `mdnsd` | Static string (built-in) |

The following TXT keys are present:

| TXT key | Source | Potential content | Observed? |
|---|---|---|---|
| `serial_number` | `CPAAProxyEx` | MFi/SoC serial number | **No** |
| `deviceID` / `deviceid` | `CPAAProxyEx`, `libAirPlay.so` | Device identifier, often MAC- or UUID-derived | **No** |
| `model` | `CPAAProxyEx` | Model name | **No** |
| `features`, `extendedFeatures` | `CPAAProxyEx` | Capability bitmask | **No** |
| `srcvers`, `protovers` | `CPAAProxyEx`, `libAirPlay.so` | Software and protocol versions | **No** |
| `manufacturer` | `CPAAProxyEx` | Manufacturer name | **No** |
| `statusFlags` | `CPAAProxyEx` | Status bitmask | **No** |
| `name` | `CPAAProxyEx` | Advertised name | **No** |
| `flags` | `libAirPlay.so` | Flags | **No** |

The `serial_number` key is present alongside MFi serial handling
(`MFiPlatform_CopySerialNumber`) and a shell command that reads the SoC serial
(`cat /sys/class/sunxi_info/sys_info|grep sunxi_serial`). That is a plausible
source for the TXT value, but the population path was not observed. The key's
presence does not prove that the serial is placed in the record.

CWE-200 (exposure of sensitive information) is the primary mapping. CWE-359
(exposure of private personal information) is a candidate secondary mapping
because the identifier values were not observed.

### 4.1 Discovery model

```mermaid
flowchart LR
  CL["Host on the same link<br/>(AP client or LAN peer)"]
  subgraph DEV["Adapter"]
    MD["mdnsd<br/>mDNSResponder 2025-04-06"]
    CP["CPAAProxyEx + AirPlay libraries<br/>register/browse services and TXT keys"]
    CP --> MD
  end
  CL -->|"1. PTR _services._dns-sd._udp.local"| MD
  MD -->|"2. registered service types"| CL
  CL -->|"3. query _carplay-ctrl, _airplay,<br/>_raop, _mfi-config, _hap,<br/>_airport, _http"| MD
  MD -->|"4. SRV, A/AAAA, TXT records"| CL
  TXT["TXT keys present in the binary:<br/>serial_number, deviceID, model,<br/>features, srcvers, protovers,<br/>manufacturer, statusFlags, name"] -.->|"values not observed"| MD
```

Solid arrows are the standard DNS-SD query/response model. The dashed link is a
capability present in the binary, not an observed value. The diagram does not
use colour to carry meaning.

This is normal DNS-SD behaviour. The security question is not whether mDNS can
be queried; it is what identifying data the device chooses to publish.

## 5. Preconditions and attack path

**Preconditions**

- The attacker is on the same link as the adapter: a client joined to the
  adapter's AP, or a host on the same LAN segment if the adapter is bridged.
- mDNS advertisement is active on that link. The runtime advertisement was not
  observed in the captures; the evidence for it is static.
- The TXT record actually contains the identifying values. The values were not
  observed.

**Attack path (standard DNS-SD, not demonstrated against this device)**

1. Send a `_services._dns-sd._udp.local` PTR query.
2. Read the list of registered service types.
3. Query the CarPlay/AirPlay/mDNS service types for instance names, SRV targets,
   addresses, and TXT records.
4. Read any identifying TXT values that the device publishes.

No authentication is required, because mDNS has none. No exploit or memory
corruption is involved.

## 6. Practical consequences

### Demonstrated

- `mdnsd` is Apple mDNSResponder, Engineering Build 2025-04-06.
- The service-type strings and TXT-key strings are present in the named
  binaries.
- `mdnsd` implements the DNS-SD meta-service used for service enumeration.

### Inferred or not demonstrated

- **Actual advertisement.** No mDNS packets originating from the adapter were
  observed in the idle or reboot captures. The runtime advertisement is
  inferred from the code, not observed.
- **Actual TXT values.** Instance names, host names, and TXT values were not
  observed. The report does not claim that the serial number, deviceID, model,
  or any other value is exposed.
- **Whether `serial_number` is populated.** The key and the serial-reading code
  exist, but the path from the SoC serial to the TXT record was not traced.
- **Whether `smartBox-32B0` is the mDNS instance name.** The name is confirmed
  for the Bluetooth and AP layers, not for mDNS.
- **Phone or vehicle compromise.** None was demonstrated.

## 7. Validation method and status

- **Static:** string analysis of `mdnsd`, `CPAAProxyEx`, `libAirPlay.so`, and
  `libCoreUtils.so`; service types, TXT keys, and the DNS-SD meta-service were
  identified.
- **No mDNS capture:** the dynamic captures did not contain mDNS packets from
  the adapter, so the runtime advertisement and values were not validated.
- **2026-12-06 active query:** targeted queries for the expected service types
  from the AP-side address timed out; no adapter mDNS response was observed. A
  broad browse saw the host's own KDE Connect advertisement and unrelated
  devices on the wired network. This is a negative dynamic result; it does not
  prove the adapter never advertises. Public evidence: E-025.

**Status:** statically inferred; TXT values not observed. Confidence: low.

## 8. Sanitized evidence

Public references:

- [`../docs/network-analysis.md`](../docs/network-analysis.md) — mDNS service
  types, TXT keys, and the exposure model.
- [`../data/findings.csv`](../data/findings.csv) — `SBX-2026-12` row and
  mapping fields.
- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — CWE-200 and
  CWE-359.
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md) — TID-310 as a
  candidate mapping.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — ISTG wireless
  information-disclosure tests.
- [`../mappings/linddun.md`](../mappings/linddun.md) — Detecting and
  Identifying.

No TXT value, instance name, host name, MAC address, or serial number is
reproduced. The underlying binaries and captures are private workspace
material.

Legacy identifier: **F13** (mDNS services and TXT keys). Supporting evidence ID:
**E8** (mDNS static strings; TXT values not observed).

## 9. Remediation

### Immediate

- Review every TXT key that the device publishes. Remove `serial_number` and
  any other identifier that is not required for CarPlay/AirPlay discovery.
- Keep only the fields the controller needs: service type, protocol version,
  and the minimum capability flags.
- Document the advertised service set and the purpose of each TXT field.

### Short-term

- Confirm whether `serial_number` is populated. If it is, replace it with a
  non-sensitive, rotatable identifier, or remove it.
- Review whether browsing `_hap`, `_airport`, and `_http` is necessary; remove
  unnecessary browse types.
- Add a privacy review for discovery metadata and a test that fails if a new
  identifying TXT key is added without review.
- Consider whether the adapter's AP should be isolated from other local hosts
  where the deployment allows it.

### Long-term

- Apply data minimisation to discovery protocols: advertise only what the
  protocol requires.
- Avoid exposing hardware serial numbers or stable device identifiers on
  link-local services.
- Include mDNS metadata in the product's privacy documentation and threat
  model.
- Reassess if the device is later bridged to a larger LAN or used in a
  shared/public network.

## 10. Disclosure status

No CVE was assigned. This is a low-severity information-disclosure finding
published for completeness. The TXT values were not observed, and the report
does not claim a confirmed leak. The available evidence does not record a
vendor notification date or response; none should be inferred.

## 11. References

- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md)
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md)
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md)
- [`../mappings/linddun.md`](../mappings/linddun.md)
- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md)
- [`../docs/network-analysis.md`](../docs/network-analysis.md)
- [`../data/findings.csv`](../data/findings.csv),
  [`../data/references.csv`](../data/references.csv)
- `REF-CWE`, `REF-EMB3D`, `REF-CVSS4`, `REF-ISTG`, `REF-LINDDUN` in
  [`../data/references.csv`](../data/references.csv)

## 12. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version. Service types and TXT keys recorded; runtime values explicitly left unobserved. |
