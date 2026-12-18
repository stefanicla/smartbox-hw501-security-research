# SBX-2026-04 — Shared default WPA2 PSK removes the only access barrier

> **Status:** Dynamically and statically confirmed. One unit was joined using the default passphrase. The passphrase string is embedded in the firmware; the assessment did not verify every unit in the field.

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-04` |
| Title | Shared default WPA2 PSK removes the only access barrier |
| Qualitative severity | **High** on the adapter; the CVSS score is **High** but deliberately modest because this is a precondition for other findings. |
| Practical risk | The AP is joinable with a product-wide default password, making the local API and command injection reachable to anyone in Wi-Fi range. |
| CVSS v4.0 vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` |
| CVSS v4.0 score | **7.1 (High)** |
| Validation status | Dynamically and statically confirmed |
| Confidence | High |
| Component | hostapd / CPAAProxyEx |
| Affected version | rootfs 20250829 / app v126 |
| First seen | 2026-11-28 |
| CWE | Primary: CWE-1392 (Use of Default Credentials); Secondary: CWE-798 (Use of Hard-coded Credentials), CWE-521 (Weak Password Requirements) |
| EMB3D TIDs | `TID-311` |
| EMB3D PIDs | `PID-332, PID-3321, PID-33` |
| EMB3D MIDs | `MID-043, MID-033, MID-018` |
| ISTG tests | `ISTG-WRLS-AUTHZ-001, ISTG-WRLS-CRYPT-001, ISTG-WRLS-INFO-001` |
| LINDDUN | Detecting, Identifying |
| Legacy references | `F2` (evidence: `E2`) |
| Public report | `findings/SBX-2026-04-default-wifi-psk.md` |

The framework definitions and the metric rationale are in [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md), [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md), [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md), [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md), and [`../mappings/linddun.md`](../mappings/linddun.md).

## 2. Plain-English summary

The adapter creates its own Wi-Fi access point so that a phone can connect to it. The access point uses WPA2-PSK, the common Wi-Fi mode in which every client uses the same passphrase. The passphrase in this firmware build is the eight-digit value `88888888`.

That value is not generated per unit. It is embedded in the `CPAAProxyEx` program, written into the hostapd configuration, and printed in the device log. One unit was joined using this passphrase. Because the passphrase is shared rather than unique, anyone in Wi-Fi range who knows the default can join the adapter's network.

The access point is the only gate in front of the local management API. It is started at boot and is available whenever the adapter is powered. The test covered one unit; it does not prove that every unit in the field uses the same value, but the string is part of the firmware, not a per-unit secret.

## 3. Why this matters

The AP passphrase is the only access barrier for the local API. The API has no authentication of its own (see [SBX-2026-03](SBX-2026-03-unauthenticated-api.md)), and the command injection in [SBX-2026-01](SBX-2026-01-getlogs-command-injection.md) is reachable from the AP. A shared default turns the "attacker must be on the local network" precondition into "anyone in range who knows the product default."

The attacker does not need to break WPA2 or capture a handshake. The passphrase is known from the firmware and is printed in the log. The weakness is the shared default, not a cryptographic break of WPA2.

The test covered one unit and one firmware build. It does not establish that every unit shipped with this value. It does establish that the value is in the firmware rather than derived from a per-device secret, so units running the same build share the same default unless provisioning changes it.

## 4. Technical root cause

The passphrase is part of the application and the AP configuration:

- `CPAAProxyEx` contains the string `88888888` at file offset `0x1c8f48`.
- The hostapd configuration on the root filesystem contains the same passphrase and enables WPA2-PSK.
- The device log prints the SSID and passphrase together. The relevant lines are `app.log:86`, `app.log:211`, and `app.log:336`. The SSID and other identifiers are not reproduced here; the passphrase is reproduced because it is the subject of the finding.

The AP is started at boot. The startup scripts start `CPAAProxyEx` and `startap.sh`; `CPAAProxyEx` starts hostapd, and `startap.sh` configures the wireless interface and the local DHCP service. No user action is required to turn the AP on. The AP is therefore available whenever the adapter is powered.

The passphrase is eight numeric digits. That is a weak passphrase by length and alphabet (CWE-521), but the more important issue is that it is a product-wide default (CWE-1392) and is embedded in the firmware (CWE-798). Even a longer shared value would still be a default credential if every unit used it.

```mermaid
flowchart TB
    subgraph R["Wi-Fi range"]
        C["Any Wi-Fi client in range"]
    end
    C -->|"knows the shared default PSK 88888888"| A["Adapter AP<br/>WPA2-PSK"]
    A -->|"network access"| H["HTTP API on port 80<br/>no authentication"]
    H --> F["Settings, logs, firmware update,<br/>reset, P2P switch"]
    X["PSK is embedded in the firmware,<br/>not generated per unit"] -.-> A
    A -.->|"the PSK is the only access barrier"| H
```

## 5. Preconditions and attack path

1. The adapter is powered. The AP starts at boot; no user action is required.
2. The attacker is within Wi-Fi range and knows the default passphrase `88888888`. The value is in the firmware and in the device log.
3. The attacker joins the AP using that passphrase. No other credential is needed.
4. The attacker is now on the same network as the local API and can reach the handlers described in [SBX-2026-03](SBX-2026-03-unauthenticated-api.md), including the `/getlogs` injection described in [SBX-2026-01](SBX-2026-01-getlogs-command-injection.md).

No user interaction is required beyond powering the device. The attacker does not need to crack the passphrase or capture a handshake.

## 6. Practical consequences

| Consequence | Status |
|---|---|
| AP join with the default PSK `88888888` | **Demonstrated** on one unit |
| PSK is embedded in `CPAAProxyEx` | **Demonstrated** statically |
| PSK is written in the hostapd configuration | **Demonstrated** statically |
| PSK is printed in the device log | **Demonstrated** statically |
| AP is started at boot and available whenever powered | **Confirmed** from the startup scripts |
| Every unit in the field uses the same PSK | Not demonstrated; the string is shared in the firmware build |
| WPA2 passphrase cracking or handshake capture | Not tested; not needed because the default is known |
| Access to the unauthenticated API after joining | Demonstrated network access; the API use is described in [SBX-2026-03](SBX-2026-03-unauthenticated-api.md) |
| Compromise of a paired phone or the vehicle | Not demonstrated |
| Interception of user traffic on the AP | Not demonstrated |

The demonstrated part is the join and the presence of the string in the firmware and log. The "product-wide" wording describes the firmware build: the value is not per-unit. It is not a claim that every shipped unit was tested.

## 7. Validation method and status

The finding was validated dynamically on 2026-11-28 and confirmed statically from the firmware:

- **Dynamic:** one unit was joined using the default passphrase `88888888`.
- **Static:** the passphrase was located in `CPAAProxyEx` at file offset `0x1c8f48`, in the hostapd configuration, and in the device log at lines 86, 211, and 336. The boot scripts were reviewed to confirm that the AP starts automatically.

The dynamic test covered one unit. The static test covered one firmware build. The assessment did not enumerate field units or factory provisioning records. Status: **dynamically and statically confirmed**. Confidence: **High** for the tested unit and build; the claim that every unit uses the same value is explicitly not made.

## 8. Sanitized evidence

The private capture packages are not redistributed. Sanitized public excerpts, where included in this repository, belong under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/); hashes belong under [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/).

| Evidence | What it shows | Legacy reference |
|---|---|---|
| `CPAAProxyEx` file offset `0x1c8f48` | The default PSK string is embedded in the application | `E2`, `F2` |
| hostapd configuration on the root filesystem | The AP uses the same PSK with WPA2-PSK | `E2`, `F2` |
| `app.log:86`, `app.log:211`, `app.log:336` | The device log prints the SSID and PSK at runtime. The SSID and other identifiers are not reproduced in this report | `E2`, `F2` |
| Live join record | One unit accepted `88888888` as the WPA2 passphrase | `E2`, `F2` |

The device log is not published in full because it contains network identifiers and personal data. The PSK is reproduced because it is the subject of the finding. No network identifier, phone identifier, or host identifier is reproduced here.

## 9. Remediation

### Immediate

- Generate a unique random PSK for each unit at manufacturing or at first boot. Do not ship a product-wide value.
- Print the per-unit PSK on the device label or a QR code, and require the owner to change it if the product supports a change.
- Stop logging the PSK. Log the SSID and connection events if needed, but not the passphrase.
- If a fixed default is required for recovery, make it per-unit and rotate it after provisioning.

### Short-term

- Move to WPA3-SAE, or use WPA2 with a strong unique passphrase. Provide an easy provisioning path (QR code, Bluetooth, or a companion app) so a unique passphrase does not make setup difficult.
- Add authentication to the local management API so the AP passphrase is not the only barrier (see [SBX-2026-03](SBX-2026-03-unauthenticated-api.md)).
- Make factory reset regenerate the PSK, and document the behavior.
- Review the log bundle and any support workflow that collects it so the PSK is redacted.

### Long-term

- Provision per-device credentials and certificates, backed by a secure element or a protected key store.
- Give each unit a unique pairing identity, not only a unique network passphrase.
- Add a privacy review of every identifier written to logs and a provisioning audit that verifies uniqueness across a production sample.

## 10. Disclosure status

No CVE identifier is assigned or claimed in this report. The material available for this publication contains no record of vendor notification, coordination, or a disclosure timeline, so none is asserted here. The finding is published from the owner's own device testing and static analysis. Full exploit payloads are withheld from this repository and are held in the private disclosure package. If a CVE is assigned or the vendor responds, this section should be updated with the identifier and dates; nothing in this report should be read as a CVE assignment.

The live test joined the AP with the default passphrase. No traffic interception was performed as part of this test, and no data was collected beyond what is described in this report.

## 11. References

- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — CWE mapping and rationale.
- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md) — CVSS v4.0 vector and score rationale.
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md) — EMB3D TIDs, PIDs, and MIDs.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — ISTG coverage and test status.
- [`../mappings/linddun.md`](../mappings/linddun.md) — LINDDUN privacy categories.
- [`../data/findings.csv`](../data/findings.csv) — machine-readable header fields.
- [`../data/references.csv`](../data/references.csv) — pinned framework versions and access dates.
- MITRE CWE 5.0 — <https://cwe.mitre.org/> (`REF-CWE`).
- FIRST CVSS v4.0 — <https://www.first.org/cvss/v4.0/> (`REF-CVSS4`).
- MITRE EMB3D 2.0.2 — <https://emb3d.mitre.org/> (`REF-EMB3D`).
- OWASP IoT Security Testing Guide — <https://owasp.org/www-project-iot-security-testing-guide/> (`REF-ISTG`).
- LINDDUN — <https://linddun.org/> (`REF-LINDDUN`).

No vendor advisory or CVE record is cited because none is recorded in the source material for this finding.

## 12. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version. Header fields aligned with `data/findings.csv`; legacy IDs preserved. |
