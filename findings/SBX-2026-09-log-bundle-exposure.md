# SBX-2026-09 — Log bundle exposes PSK, network identifiers, and phone data

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-09` |
| Title | Log bundle exposes PSK, network identifiers, and phone data |
| Qualitative severity | `Medium technical / High privacy` |
| CVSS v4.0 | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` — 7.1 |
| Validation status | `Dynamically and statically confirmed` |
| Confidence | `High` |
| Component | `UpdateServer getlogs; app.log/bt.log` |
| Affected version | `app OTA v126 / 20250630126` |
| First seen | `2026-11-28` |
| CWE | Primary `CWE-532`; secondary `CWE-312, CWE-200, CWE-359` |
| EMB3D threats (TID) | `TID-226` |
| EMB3D properties (PID) | `PID-28, PID-34` |
| EMB3D mitigations (MID) | `MID-084, MID-017, MID-035, MID-018` |
| ISTG tests | `ISTG-DES-INFO-003, ISTG-WRLS-INFO-003, ISTG-FW[INST]-INFO-001` |
| LINDDUN | `Linking, Identifying, Detecting, Data Disclosure, Unawareness, Non-compliance` |
| Legacy references | `F4, F8, F25, F31` |
| Supporting evidence IDs | E4, E12, E26 |
| Public report | `findings/SBX-2026-09-log-bundle-exposure.md` |

The CVSS score measures the confidentiality impact of reading the bundle from
the access point. It does not measure the privacy harm from the phone
identifiers, the link key, or the possible vendor upload. The qualitative
severity is therefore split: medium as a technical information exposure, high as
a privacy exposure. See [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md) for
the scoring policy.

## 2. Plain-English summary

The adapter's local web server has a `/getlogs` handler that packs the device
logs into a tar archive and writes that archive into the same directory the web
server publishes. Any client that has joined the adapter's Wi-Fi access point
can call `/getlogs` without authentication and then download the archive. The
archive is not encrypted, is not access-controlled, and is not redacted.

The retained 305,152-byte bundle contains three files: `app.log` (244,445 B),
`dmesg.log` (24,131 B), and `bt.log` (32,768 B). `app.log` contains the AP
passphrase, the SSID and BSSID, the chip ID, the paired phone's Bluetooth name
and MAC address, and `+AUTHREQ` authentication frames. `bt.log` contains a
Bluetooth link key. The bundle therefore hands a same-AP attacker both the
credential for the access point and long-lived identifiers and key material
belonging to the adapter and the paired phone.

The user interface can also upload the bundle to a vendor endpoint, but no
upload was observed in this assessment. The upload is performed by the browser
after a user action; it is not an automatic device upload. Vendor retention is
unknown.

## 3. Why this matters

- **The bundle defeats the only access barrier.** The AP passphrase is a
  product-wide default (see `SBX-2026-04`). Anyone who downloads the bundle
  learns that passphrase and the network identifiers, so the log exposure can
  bootstrap further access to the unauthenticated local API.
- **The data is personal and long-lived.** Phone Bluetooth names and MAC
  addresses identify which phones were paired and when. A Bluetooth link key is
  a long-lived credential. Exposing it to every client on the AP is a
  disproportionate disclosure for a diagnostic log.
- **It is reachable without exploitation.** The command injection in the same
  handler (`SBX-2026-01`) is more severe, but the log bundle does not require
  it. A plain `POST /getlogs` followed by a `GET` of the returned filename is
  enough.
- **The privacy harm is broader than the CVSS number.** CVSS measures
  confidentiality on the adapter. The LINDDUN analysis also records linking,
  identifying, detecting, unawareness, and possible non-compliance because the
  bundle can be uploaded to a vendor whose retention and consent model were not
  established.

## 4. Technical root cause

`UpdateServer` (SHTTPD 1.42) exposes `/getlogs` on port 80 with no
authentication, session, or authorization. The handler:

1. copies the application log and kernel log into a staging directory
   (`app.log`, `dmesg.log`);
2. builds a tar archive with a shell command of the form
   `tar -cvf "<webroot>/applogs-%s-%s-%s-%s.tar" -C /tmp/logs .`, where the
   `%s` fields include the client-supplied `datetime` and optional vehicle
   fields;
3. returns the archive name in `{"logsurl": ...}`.

The web root is a RAM copy under `/tmp/boxupdate/`, which is the same document
root served by SHTTPD. The archive is therefore directly downloadable. The
filename is timestamp-based and predictable, and the response tells the caller
the exact name.

The underlying logging is the root cause of the data exposure. `app.log`
records the AP passphrase, SSID, and BSSID at startup, plus the chip ID, phone
Bluetooth name/MAC, and `+AUTHREQ` frames at runtime. The Bluetooth stack
records `Get Link Key` output in `bt.log`. No redaction is applied before the
archive is written, and the archive is not restricted to an authenticated
administrator.

This finding is about the exposure of the log bundle. The command injection in
the `datetime` field of the same handler is tracked separately as
`SBX-2026-01`; the bundle can be obtained without using that injection.

## 5. Preconditions and attack path

**Preconditions**

- The attacker is within Wi-Fi range of the adapter and can join its AP. The
  default PSK is product-wide (`SBX-2026-04`), so this is not a strong
  precondition.
- The adapter is running normally and `UpdateServer` is listening on port 80.
  No credentials, session, or CSRF token are required.

**Attack path**

1. Join the adapter AP (or already be on it).
2. `POST /getlogs` with any accepted `datetime` value. The server creates the
   archive in the served directory and returns `logsurl`.
3. `GET /<logsurl>` to download the tar.
4. Read `app.log`, `dmesg.log`, and `bt.log` from the archive.

No root access, command injection, or firmware modification is needed. The
optional vendor upload is a separate, browser-driven step: the UI fetches the
tar and issues an HTTP `PUT` to the vendor log endpoint after the user submits
the log form. That upload was not observed.

## 6. Practical consequences

### Demonstrated

- A `POST /getlogs` against the live device returned HTTP 200 and a `logsurl`.
  A subsequent `GET` of that URL returned HTTP 200 with a 305,152-byte POSIX
  tar archive.
- The retained archive contains `app.log` (244,445 B), `dmesg.log` (24,131 B),
  and `bt.log` (32,768 B).
- `app.log` contains the AP passphrase, SSID/BSSID, chip ID, phone Bluetooth
  name/MAC, and `+AUTHREQ` frames.
- `bt.log` contains the Bluetooth link key (printed three times in the analysed
  log).
- The bundle is retrievable by an unauthenticated client on the AP while it
  remains in the RAM web root.

### Inferred or not demonstrated

- **Vendor upload and retention.** The UI contains the upload code, but no
  upload was observed. The upload is browser-driven and requires a user action;
  it is not an automatic device-to-vendor transfer. Vendor ownership, retention
  period, and consent model are unknown.
- **Vehicle details.** The `getlogs` form accepts brand, model, year, and
  problem text, and the server appends a `LogReport` block to `app.log`. Those
  fields are present only if a user fills the form; they are not necessarily in
  the observed bundle.
- **Phone or vehicle compromise.** No phone or vehicle compromise was
  demonstrated. The exposed data is stored on the adapter; the assessment did
  not show that the link key or phone identifiers were used to impersonate a
  phone or decrypt a session.
- **Automatic cleanup.** The exact cleanup policy for `applogs-*.tar` was not
  established. The web root is in RAM, so the archive is volatile across a
  reboot, but the evidence does not prove when or whether it is removed during
  normal operation.
- **Cross-unit data.** The AP passphrase is product-wide; the phone name/MAC
  and link key are specific to the unit and the paired phone. The report does
  not generalise the phone data to other units.

## 7. Validation method and status

- **Static:** analysis of `UpdateServer` strings and handler flow, the
  `tar -cvf` command construction, the served web-root path, and the logging
  behaviour of `CPAAProxyEx` and the Bluetooth stack.
- **Dynamic:** live `POST /getlogs` and `GET` of the returned archive from a
  host joined to the AP; HTTP 200 and a 305,152-byte archive were observed.
- **Bundle inspection:** the retained archive was listed and its three members
  were measured. The log contents were inspected for the data categories
  listed above; raw values are not reproduced here.
- **Cross-check:** the UDISK-dumped `app.log` is a different copy from the
  bundle's `app.log`. The UDISK copy is 283,118 B, 4,290 lines, and covers 28
  boot sessions; the bundle copy is 244,445 B. Both contain overlapping
  sensitive categories, but they are not the same file.

**Status:** dynamically and statically confirmed. Confidence: high.

**Evidence correction.** An earlier evidence-index entry stated that the
305,152-byte archive was missing. That statement is stale. The archive is
retained in the project workspace at
`artifacts/device/logs-20261128-120430/` as `logs.tar` and `dl.bin` (305,152 B
each), with the extracted members under `extract/`. The member sizes match the
observed bundle. The archive is private workspace material and is not published
in this repository.

## 8. Sanitized evidence

Public references:

- [`../docs/network-analysis.md`](../docs/network-analysis.md) — HTTP surface,
  `/getlogs`, and log-bundle observations.
- [`../data/findings.csv`](../data/findings.csv) — `SBX-2026-09` row and
  mapping fields.
- [`../evidence/README.md`](../evidence/README.md) — publication classes and
  redaction policy.
- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md),
  [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md),
  [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md), and
  [`../mappings/linddun.md`](../mappings/linddun.md) — framework mappings.

Retained bundle (private workspace, project-relative):

| Item | Size | Note |
|---|---:|---|
| `artifacts/device/logs-20261128-120430/logs.tar` | 305,152 B | POSIX tar, observed download |
| `artifacts/device/logs-20261128-120430/dl.bin` | 305,152 B | Same content as `logs.tar` |
| `extract/app.log` | 244,445 B | Bundle copy; PSK, SSID/BSSID, chip ID, phone name/MAC, AUTHREQ |
| `extract/dmesg.log` | 24,131 B | Kernel/boot messages |
| `extract/bt.log` | 32,768 B | Bluetooth handshake and link-key output |

Data elements and why they matter:

| Data element | Source in bundle | Why it matters |
|---|---|---|
| AP passphrase | `app.log` | Joins the AP; the only gate in front of the unauthenticated API (`SBX-2026-04`). |
| SSID / BSSID | `app.log` | Identifies the network and device; supports tracking and correlation. |
| Chip ID | `app.log` | Device identifier; may support correlation or targeting. |
| Phone Bluetooth name and MAC | `app.log` | Personal identifiers; reveals which phone paired or connected. |
| `+AUTHREQ` frame | `app.log` | Bluetooth module/host authentication metadata. It is not a phone link key. The 32-byte body was identical in 27 of 28 boots in the analysed UDISK copy, which is consistent with a static-key construction; a replay weakness is inferred, not demonstrated. |
| Bluetooth link key | `bt.log` | Long-lived BR/EDR credential; printed three times. Exposure to anyone who downloads the bundle. |
| Kernel/boot messages | `dmesg.log` | Hardware, driver, partition, and boot configuration details. |
| Vehicle details (optional) | `LogReport` block appended from the `getlogs` form | Present only if the user fills brand/model/year/problem; not necessarily in the observed bundle. |

### Data flow

```mermaid
flowchart LR
  subgraph DEV["Adapter, AP 192.168.5.1"]
    AL["app.log: AP passphrase,<br/>SSID/BSSID, chip ID,<br/>phone name/MAC, AUTHREQ"]
    DL["dmesg.log: boot and<br/>kernel messages"]
    BL["bt.log: Bluetooth<br/>handshake, link-key output"]
    GL["UpdateServer /getlogs"]
    TAR["web root /tmp/boxupdate/<br/>applogs-*.tar"]
    AL --> GL
    DL --> GL
    BL --> GL
    GL -->|"tar -cvf"| TAR
  end
  C["Any client on the AP"] -->|"POST /getlogs, no auth"| GL
  C -->|"GET applogs-*.tar, no auth"| TAR
  C -.->|"UI fetch and PUT,<br/>browser-driven, not observed"| V["Vendor log endpoint"]
```

Solid arrows were observed in the assessment. The dashed arrow is a path
present in the UI but not observed; no vendor upload is claimed.

The following are deliberately not reproduced: the AP passphrase value, phone
names or MAC addresses, BSSIDs, the chip ID value, `AUTHREQ`/`AUTHRSP` bodies,
and Bluetooth link-key bytes. They are described by type, length, and role
only, consistent with [`../evidence/README.md`](../evidence/README.md).

Legacy identifiers are preserved for traceability: **F4** (log tar written to
the web root), **F8** (phone name/MAC stored in logs and settings), **F25**
(`app.log` contents and downloadable bundle), **F31** (`app.log` identifier
statistics). Supporting evidence IDs: **E4** (log tar), **E12** (identifiers in
logs and `boxsettings.ini`), **E26** (`app.log` counts).

## 9. Remediation

### Immediate

- Require authentication and authorization for `/getlogs`; do not treat
  "joined to the AP" as sufficient authorization for a diagnostic bundle.
- Stop writing the archive into the served web root. Stream it to the
  authenticated caller, or write it outside the document root with an
  unguessable, access-controlled name.
- Redact the bundle before storage and before any upload: remove the AP
  passphrase, SSID/BSSID, chip ID, phone name/MAC, `AUTHREQ`/`AUTHRSP`, and all
  link-key output.
- Remove `bt.log` from the downloadable bundle, or reduce it to a
  non-sensitive summary. Disable verbose Bluetooth-stack key logging in
  release builds.
- Delete the archive after download and on a short timer; document the cleanup
  behaviour.

### Short-term

- Replace the product-wide AP passphrase with a unique per-device passphrase
  (`SBX-2026-04`), and rotate it after any log exposure.
- Treat any device whose bundle was downloaded as exposed: rotate the
  Bluetooth link keys and the AirPlay pairing identity, and re-pair the phone.
- Make the vendor upload explicit, consented, and documented, with a stated
  retention period and a deletion path. Do not upload the raw bundle by
  default.
- Ensure `factoryreset` erases logs and pairing material, and verify that the
  log archive is not retained across reset.

### Long-term

- Adopt data minimisation at the logging layer: log event categories and
  status codes, not credentials or identifiers.
- Build a structured redaction step into the log pipeline, with tests that fail
  if a known-sensitive field reaches an archive.
- Store link keys in a secure element or TEE, or encrypt them with a
  device-bound key; do not keep them in plaintext on writable storage
  (cross-reference `SBX-2026-06`).
- Add a privacy review and a retention policy for every diagnostic upload
  path, including the browser-driven vendor upload.

## 10. Disclosure status

No CVE was assigned. This document is the public disclosure record in this
repository. The available evidence does not record a vendor notification date
or vendor response; none should be inferred. The bundle and the underlying
logs remain private workspace material and are not published.

## 11. References

- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md) — CVSS v4.0 vector and
  scoring rationale.
- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — CWE-532 and related
  weaknesses.
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md) — TID-226 and
  mitigation mapping.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — ISTG test
  coverage.
- [`../mappings/linddun.md`](../mappings/linddun.md) — privacy categories.
- [`../docs/network-analysis.md`](../docs/network-analysis.md) — HTTP surface,
  `/getlogs`, and capture summary.
- [`../data/findings.csv`](../data/findings.csv) and
  [`../data/references.csv`](../data/references.csv) — structured finding and
  reference records.
- `REF-CWE`, `REF-EMB3D`, `REF-CVSS4`, `REF-ISTG`, `REF-LINDDUN` in
  [`../data/references.csv`](../data/references.csv).

## 12. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version. Records the retained 305,152-byte bundle and corrects the earlier stale claim that the archive was missing. |
