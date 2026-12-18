# SBX-2026-01 — Unauthenticated root command injection via `/getlogs`

> **Status:** Dynamically confirmed. A benign marker was written and downloaded, and a second request read `/proc/self/status` and showed UID/GID 0 with full capabilities. No destructive action was taken. The injected `id` output was not captured (the saved file is 0 bytes), so this report does not rely on `id` output.

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-01` |
| Title | Unauthenticated root command injection via /getlogs |
| Qualitative severity | **Critical** on the adapter. The CVSS score is **High** because impact on the phone or vehicle was not demonstrated. |
| Practical risk | Anyone who joins the local AP can run commands as root on the adapter. Phone or vehicle compromise was not demonstrated. |
| CVSS v4.0 vector | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| CVSS v4.0 score | **8.7 (High)** |
| Validation status | Dynamically confirmed |
| Confidence | High |
| Component | UpdateServer (SHTTPD 1.42) |
| Affected version | app OTA v126 / 20250630126 |
| First seen | 2026-11-28 |
| CWE | Primary: CWE-78 (Improper Neutralization of Special Elements used in an OS Command); Secondary: CWE-306 (Missing Authentication for Critical Functionality) |
| EMB3D TIDs | `TID-310, TID-204` |
| EMB3D PIDs | `PID-331, PID-311, PID-33, PID-2321` |
| EMB3D MIDs | `MID-018, MID-038, MID-071, MID-078` |
| ISTG tests | `ISTG-DES-INPV-002, ISTG-DES-AUTHZ-001, ISTG-WRLS-INPV-002` |
| LINDDUN | Not a privacy finding |
| Legacy references | `F5; F1/F4 preconditions` (evidence: `E5`; `E1`/`E4`) |
| Public report | `findings/SBX-2026-01-getlogs-command-injection.md` |

The qualitative severity and the CVSS score measure different things. The first describes the consequence on the adapter; the second is deliberately conservative and does not assume that a compromised adapter compromises a paired phone or a vehicle. The framework names and the metric rationale are in [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md), [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md), [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md), and [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md).

## 2. Plain-English summary

The adapter runs a small web server that a phone or browser uses to configure it. One of its pages, `/getlogs`, creates a downloadable archive of the device's logs. To build the archive, the server pastes text supplied by the caller into a command line and hands that line to the Linux shell. The text is not cleaned first, so characters that the shell treats as instructions are executed.

In the test, a harmless command was sent through the `datetime` field. The server returned a normal success response, the test file appeared in the web root, and the file could be downloaded from the adapter. A second request read the status of the process executing the command and showed that it was running as the root user with full capabilities.

In plain terms: an unauthenticated caller on the adapter's Wi-Fi network can run commands on the adapter as its most privileged user. This is a local/adjacent attack, not an Internet-facing one. The confirmed test wrote and downloaded a marker file and read a status file; it did not steal keys, install persistent code, or compromise a phone or vehicle.

## 3. Why this matters

The adapter is the wireless link between a phone and the car's head unit for CarPlay and Android Auto. It also stores pairing state and runs the services that handle the local management UI. Root command execution means an attacker controls the software that handles that link, not just the configuration page. That is a much stronger position than a settings bug: the attacker can read or change anything the server process can reach, and can use the same access to stage further changes.

The practical reach is set by the network. The service is on the adapter's own access point. An attacker must first join that AP; the AP uses a shared default WPA2 passphrase (see [SBX-2026-04](SBX-2026-04-default-wifi-psk.md)). No port forwarding or Internet exposure was found. Once on the AP, no password, token, or session is needed for `/getlogs`.

The test demonstrated command execution as root, a marker write and download, and a status read. Persistence, theft of stored keys, and use of the adapter as a foothold to other hosts are capabilities of root access, not results that were demonstrated. Phone or vehicle compromise was not demonstrated.

## 4. Technical root cause

### The handler and the sink

`UpdateServer` is a stripped RISC-V ELF built on SHTTPD 1.42. It is started by `CPAAProxyEx` as `/tmp/UpdateServer -root /tmp/boxupdate/ -index_files index_cptowlcp.html`. The `/getlogs` handler accepts a JSON body with `datetime`, `carbrand`, `carmodel`, `carmakeyear`, and `carproblem`.

The binary contains the command template:

```text
tar -cvf "%s/applogs-%s-%s-%s-%s.tar" -C /tmp/logs .
```

The first `%s` is the web root. The four following `%s` positions are filled from client-supplied fields, including `datetime`. The handler builds the string and passes it to `system()`. The binary imports `system` and contains a small wrapper whose body is effectively `system(cmd)`; the log handler reaches `system()` through that path.

`system()` does not execute a program directly. It passes the string to `/bin/sh -c`. The shell therefore interprets metacharacters in the client field, such as command substitution, backticks, semicolons, pipes, `&&`, and redirections. In the reviewed logic, the field is not validated against a timestamp format, not quoted as a single argument, and not escaped before the call.

### Why the response reflected the field

The handler returns `{"logsurl":"applogs-<fields>.tar"}`. Because the filename is built from the same fields, the response echoes the injected text. That reflection is a symptom, not a separate vulnerability: it is how the test confirmed that the field reached the command. The execution happens because the same field is placed in the shell command line.

### Privilege

The shell inherits the user of the `UpdateServer` process. In the test, the injected command read `/proc/self/status`, which reported:

- `Uid: 0 0 0 0`
- `Gid: 0 0 0 0`
- full permitted, effective, and bounding capability sets

This confirms that the `system()` child ran as root. It is direct evidence for the `/getlogs` path. It does not, by itself, prove the privilege of every other code path in the process.

```mermaid
sequenceDiagram
    autonumber
    participant A as Attacker on AP
    participant U as UpdateServer
    participant H as getlogs handler
    participant S as Shell (UID 0)
    participant T as tar or injected command

    A->>U: POST /getlogs with datetime field
    U->>H: dispatch request
    H->>H: build tar command with client fields
    H->>S: system(command)
    S->>T: run tar and shell-expanded command
    T-->>S: exit status
    S-->>H: return status
    H-->>U: response with logsurl
    U-->>A: HTTP 200
    Note over S: UID 0 confirmed via /proc/self/status
```

## 5. Preconditions and attack path

1. The attacker is within Wi-Fi range and can join the adapter's AP. The AP uses a shared default WPA2 passphrase (see [SBX-2026-04](SBX-2026-04-default-wifi-psk.md)). No other network path to the service was found.
2. The attacker sends an unauthenticated `POST /getlogs` request. The request needs a JSON body; no session, token, or credential is required.
3. The `datetime` field (or another field placed in the same command template) contains shell metacharacters.
4. The handler builds the `tar` command and calls `system()`.
5. The shell executes the injected command as the `UpdateServer` user, which the test showed to be root.
6. The handler returns HTTP 200 with a `logsurl`. Files written into the served web root can also be retrieved over HTTP.

No user interaction is required beyond the device being powered and the attacker being on the AP. No Internet-facing service was found.

## 6. Practical consequences

| Consequence | Status |
|---|---|
| Unauthenticated command execution as root on the adapter | **Demonstrated** |
| Arbitrary file write within the server's reach (benign marker written to the web root) | **Demonstrated** |
| Reading the executing shell's `/proc/self/status` (UID/GID 0, full capabilities) | **Demonstrated** |
| Reading stored logs, settings, or key material; changing configuration; installing code | Capability of root access; not demonstrated in this test |
| Persistence across reboot | Capability; not demonstrated |
| Use of the adapter as a foothold to other hosts on the network | Capability; not demonstrated |
| Compromise of a paired phone or the vehicle | Not demonstrated |
| Internet-wide exploitation | Not demonstrated; the service is on the local AP |

The confirmed effects were limited to volatile files under `/tmp` during the test, and those files were removed afterwards. No firmware or settings were modified.

## 7. Validation method and status

The finding was confirmed dynamically on 2026-11-28 against the tested unit. The test used benign marker commands only:

- A marker command was sent through the `datetime` field. The server returned HTTP 200, the marker file was written into the served web root, and a `GET` of the marker returned HTTP 200 with the expected test string.
- A second command read `/proc/self/status` into a file in the web root. The downloaded file showed `Uid: 0 0 0 0`, `Gid: 0 0 0 0`, and full capability sets.
- A separate attempt to capture `id` produced a 0-byte file. The root conclusion rests on `/proc/self/status`, not on `id`.
- The test files and generated tar archives were removed through the same vector, and the removals were checked.
- **2026-12-06 validation update:** a second read-only pass read the web server's own `/proc/195/status`. It returned `Uid: 0 0 0 0`, `Gid: 0 0 0 0`. PID 195 is the `UpdateServer` process (`/tmp/UpdateServer -root /tmp/boxupdate/ ...`). The earlier test proved the shell child was root; this confirms the server itself is root.

Status: **dynamically confirmed**. Confidence: **High**. The test was run on one unit and one firmware version. The exact handler reconstruction is partial because some RISC-V instructions in the binary use Andes/custom encodings that generic decompilers do not fully decode; the confirmed runtime behavior is not affected by that limitation.

## 8. Sanitized evidence

The private capture packages are not redistributed. This section records what they contain and preserves the legacy identifiers. Sanitized public excerpts, where included in this repository, belong under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/); binary hashes belong under [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/).

| Evidence | What it shows | Legacy reference |
|---|---|---|
| `getlogs-test-20261128-191526/run.txt` | `POST /getlogs` returned HTTP 200; the `logsurl` value reflected the client field; the marker was downloadable | `E5`, `E1`, `F5` |
| `getlogs-test-20261128-191526/marker.txt` | The marker file content returned by the web server | `E5`, `F5` |
| `getlogs-test-20261128-191526/rea_status.txt` | `/proc/self/status` from the injected command: UID/GID 0 and full capabilities | `E5`, `F5` |
| 2026-12-06 runtime check | Web server's own `/proc/195/status`: Uid/Gid 0; PID 195 is `UpdateServer` | `E-023` |
| `getlogs-test-20261128-191526/payload.json`, `status_payload.json` | The injected request bodies. The command strings are not reproduced in this report | `E5`, `F5` |
| `UpdateServer` command strings | The `tar` template and the `system()` wrapper; caller at the log handler | `E3` static evidence |
| Device application log, lines 3719–3721 | The client timestamp was appended to the log report, showing the field is handled as data | `F5` supporting evidence |

The device log is not published because it contains personal identifiers. The PSK and network identifiers are outside the scope of this finding. No key material, pairing secret, password hash, or phone identifier is reproduced here.

## 9. Remediation

### Immediate

- Disable `/getlogs` or restrict it to an authenticated administrative path until the command construction is fixed.
- Replace the `system()` call with an argument-vector execution API such as `execve()` or `posix_spawn()`. Pass the archive name and the log directory as separate arguments, not as one shell string.
- Generate the archive name on the server from a fixed pattern and a server-side timestamp. Do not place client text in a filename or a command line.
- Validate `datetime` against a strict format (for example, a fixed-length digit string) and reject anything else. Validation is a defense in depth; it is not a substitute for removing the shell.

### Short-term

- Require authentication and authorization for every management handler, not only `/getlogs`.
- Run `UpdateServer` as an unprivileged user with a minimal view of the filesystem, and drop capabilities that the service does not need. A command injection should not yield root.
- Remove `Access-Control-Allow-Origin: *` and add CSRF protection to state-changing handlers (see [SBX-2026-03](SBX-2026-03-unauthenticated-api.md)).
- Add request logging and rate limiting so repeated probes are visible.

### Long-term

- Audit every `system()` and `popen()` call site in the firmware. Replace shell use with native APIs wherever possible.
- Add a signed firmware update and a verified boot chain (see [SBX-2026-02](SBX-2026-02-unsigned-firmware-update.md) and [SBX-2026-07](SBX-2026-07-unverified-boot.md)) so a root compromise is not the final word on the device.
- Add regression tests that send shell metacharacters to every field that reaches a command, and include an independent penetration test of the management API.

## 10. Disclosure status

No CVE identifier is assigned or claimed in this report. The material available for this publication contains no record of vendor notification, coordination, or a disclosure timeline, so none is asserted here. The finding is published from the owner's own device testing and static analysis. Full exploit payloads are withheld from this repository and are held in the private disclosure package. If a CVE is assigned or the vendor responds, this section should be updated with the identifier and dates; nothing in this report should be read as a CVE assignment.

The dynamic test used benign markers only. No data was exfiltrated, no persistent code was installed, and the test files were removed.

## 11. References

- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — CWE mapping and rationale.
- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md) — CVSS v4.0 vector and score rationale.
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md) — EMB3D TIDs, PIDs, and MIDs.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — ISTG coverage and test status.
- [`../data/findings.csv`](../data/findings.csv) — machine-readable header fields.
- [`../data/references.csv`](../data/references.csv) — pinned framework versions and access dates.
- MITRE CWE 5.0 — <https://cwe.mitre.org/> (`REF-CWE`).
- FIRST CVSS v4.0 — <https://www.first.org/cvss/v4.0/> (`REF-CVSS4`).
- MITRE EMB3D 2.0.2 — <https://emb3d.mitre.org/> (`REF-EMB3D`).
- OWASP IoT Security Testing Guide — <https://owasp.org/www-project-iot-security-testing-guide/> (`REF-ISTG`).

No vendor advisory or CVE record is cited because none is recorded in the source material for this finding.

## 12. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version. Header fields aligned with `data/findings.csv`; legacy IDs preserved. |
