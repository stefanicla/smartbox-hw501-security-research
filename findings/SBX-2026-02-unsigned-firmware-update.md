# SBX-2026-02 — Unauthenticated firmware replacement without signature verification

> **Status:** Statically confirmed. The update handlers, the archive handling, the self-supplied MD5 check, and the write to the app partition were reconstructed from the firmware. The final flash was **not executed**. Recovery-mode exploitation was not triggered.

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-02` |
| Title | Unauthenticated firmware replacement without signature verification |
| Qualitative severity | **Critical** on the adapter. The CVSS score is **High** because the final flash was not executed and phone or vehicle impact was not demonstrated. |
| Practical risk | A crafted update can replace the app partition and persist, but the final flash step was not executed in testing. |
| CVSS v4.0 vector | `CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` |
| CVSS v4.0 score | **7.7 (High)** |
| Validation status | Statically confirmed; final flash not executed |
| Confidence | High |
| Component | UpdateServer update handler |
| Affected version | app OTA v126 / 20250630126 |
| First seen | 2026-11-28 |
| CWE | Primary: CWE-494 (Download of Code Without Integrity Check); Secondary: CWE-347 (Improper Verification of Cryptographic Signature), CWE-354 (Improper Validation of Integrity Check Value), CWE-319 (Cleartext Transmission of Sensitive Information) |
| EMB3D TIDs | `TID-211, TID-213, TID-215, TID-216` |
| EMB3D PIDs | `PID-27, PID-271, PID-273, PID-274` |
| EMB3D MIDs | `MID-026, MID-030, MID-035, MID-041` |
| ISTG tests | `ISTG-FW[UPDT]-AUTHZ-001, ISTG-FW[UPDT]-CRYPT-001, ISTG-FW[UPDT]-CRYPT-003, ISTG-FW[UPDT]-CRYPT-004, ISTG-FW[UPDT]-LOGIC-001` |
| LINDDUN | Not a privacy finding |
| Legacy references | `F3, F17` (evidence: `E3`, `E14`) |
| Public report | `findings/SBX-2026-02-unsigned-firmware-update.md` |

The framework definitions and the metric rationale are in [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md), [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md), [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md), and [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md).

## 2. Plain-English summary

The adapter can update its application firmware through the same local web server that serves the configuration UI. The server accepts the update in pieces, writes the pieces to a temporary archive, unpacks the archive, checks an MD5 fingerprint of the new application image, and then writes the image directly to the flash partition that holds the application.

The problem is where the fingerprint comes from. The MD5 value is inside the same archive as the image. An MD5 value is only a fingerprint: if the sender supplies both the file and the fingerprint, the check proves that the file matches the fingerprint the sender chose. It does not prove that the image came from the vendor. There is no cryptographic signature, no encrypted transport, no server-side hardware or version check, and no anti-rollback check in the reviewed path.

An attacker who can reach the local update handlers can therefore prepare an archive containing their own `app.img` and a matching `appmd5sum.txt`, upload it in chunks, and ask the device to apply it. The final write was not executed in testing, so this is a confirmed code path, not a demonstrated flash. If the write succeeds, the modified application would be expected to run on the next boot; that boot behavior was not tested.

## 3. Why this matters

Firmware is the deepest control point on the adapter. A successful replacement would not need the command-injection bug described in [SBX-2026-01](SBX-2026-01-getlogs-command-injection.md); it would put attacker-controlled code into the application partition, where it would run with the adapter's privileges and could survive a reboot. It also gives the attacker a way to change behavior that the management API does not expose.

The device cannot tell vendor firmware from attacker firmware because the only authenticity signal in the reviewed path is an MD5 supplied by the caller. A signature would bind the image to a key the device trusts; an MD5 from the same archive binds the image only to itself. The missing transport protection is a second path: the shipped UI fetches update chunks over plain HTTP from a hard-coded vendor host, so an on-path attacker or a compromised server could substitute chunks before they reach the device.

This is a high-impact code path, but it was not exercised. No update archive was uploaded, `/requestupdate` was not called with a crafted image, and no flash was performed. The persistence and code-execution consequences are inferences from the code, not observed results. Recovery mode uses the same `UpdateServer` binary, so it does not add a separate gate; that path was not triggered either.

## 4. Technical root cause

### Update staging: `uploadappdatas`

`/uploadappdatas` accepts a JSON body with a base64 `data` field plus `version`, `pos`, `count`, and `datasize`. The handler decodes the base64 chunk and appends it to `/tmp/appupdate/appupdate.tar`. The handler does not authenticate the caller and, in the reviewed flow, does not verify that the chunks come from the vendor or bind the upload to a trusted manifest.

### Extraction and check: `requestupdate`

`/requestupdate` takes no parameters. The reviewed handler logic performs these steps:

```text
tar -xvf /tmp/appupdate/appupdate.tar -C /tmp/appupdate/
md5sum /tmp/appupdate/app.img        -> compare with appmd5sum.txt
umount /mnt/app
dd if=/tmp/appupdate/app.img of=/dev/by-name/app bs=512 seek=... skip=... count=...
```

The comparison is between `md5sum app.img` and the first field of `/tmp/appupdate/appmd5sum.txt`. Both files are extracted from the same client-supplied archive. The check therefore detects a truncated or corrupted transfer, but it does not authenticate the image. An attacker who builds the archive can make the two values match.

The handler then unmounts `/mnt/app` and writes the image directly to `/dev/by-name/app`. No A/B slot, post-write signature check, or rollback to a known-good image was observed in the reviewed flow.

### Missing controls

| Control | Expected behavior | Observed in this build | Effect |
|---|---|---|---|
| Authentication and authorization | Only an authorized administrator can stage or apply an update | No authentication on `/uploadappdatas` or `/requestupdate`; the same unauthenticated API is described in [SBX-2026-03](SBX-2026-03-unauthenticated-api.md) | Any client on the AP can use the update path |
| Image signature | The device verifies a vendor signature with a key it trusts | No signature verification observed | An attacker-authored image is accepted if the MD5 matches |
| Trusted integrity value | The hash or manifest comes from a trusted source, not the uploaded archive | MD5 is read from `appmd5sum.txt` inside the same archive | The check is self-referential |
| Transport protection | TLS or another authenticated channel for update delivery | The shipped UI fetches chunks over plain HTTP; the local API is HTTP | On-path substitution is possible |
| Payload encryption | The update payload is encrypted or otherwise opaque | Base64 encoding only; no encryption observed | The image format is readable and replaceable |
| Hardware and version compatibility | The server checks `hwtype` and version before writing | No server-side check observed; the UI performs some checks in the browser | A crafted or wrong image may be accepted |
| Anti-rollback | Older versions are rejected | No anti-rollback check observed | A downgrade to a vulnerable image is possible |
| Verified boot | The bootloader verifies the application image before running it | No verified boot observed (see [SBX-2026-07](SBX-2026-07-unverified-boot.md)) | A written image is not independently authenticated at boot |
| Recovery parity | The recovery update path applies the same controls | The recovery `UpdateServer` is byte-identical to the app copy; no additional gate observed | Recovery does not add protection |

These are absence findings from the reviewed strings and handler flow. They are not proof that no check exists in a library or in a code path that was not reconstructed.

### Update flow

```mermaid
flowchart TD
    A["Attacker on AP"] -->|"POST /uploadappdatas chunks"| B["UpdateServer"]
    B -->|"base64 decode and append"| C["/tmp/appupdate/appupdate.tar"]
    A -->|"POST /requestupdate"| B
    B -->|"tar -xvf"| D["app.img and appmd5sum.txt"]
    D -->|"md5sum compared with same archive"| E{"MD5 matches?"}
    E -->|"yes"| F["umount /mnt/app"]
    F -->|"dd"| G["/dev/by-name/app"]
    E -->|"no"| H["error response"]
    G --> I["New image used on next boot (inferred)"]
```

### Recovery path

`/sbin/UpdateServer` in the root filesystem is byte-identical to `bin/UpdateServer` in the app partition; both have SHA-256 `aab1adf14b6439b47c337be5e6a0f6513cf4ea81fb63c36a8c5355516232009f`. `etc/checkapp.sh` is a one-shot check at about five seconds after boot, not a continuous watchdog. If `CPAAProxyEx` is absent, the script starts hostapd and `/sbin/UpdateServer -root /etc/boxupdate/ -index_files index.html`. The same update handlers are therefore present in the recovery environment. Recovery-mode exploitation was not triggered, so this is a code-path observation, not a tested attack.

## 5. Preconditions and attack path

### Direct path from the AP

1. The attacker joins the adapter's AP. The AP uses a shared default WPA2 passphrase (see [SBX-2026-04](SBX-2026-04-default-wifi-psk.md)).
2. The attacker builds a tar archive containing an `app.img` of their choosing and an `appmd5sum.txt` whose MD5 matches that image.
3. The attacker sends the archive in base64 chunks to `/uploadappdatas` until the server has appended the complete archive.
4. The attacker sends `POST /requestupdate`.
5. The server extracts the archive, compares the image MD5 with the supplied MD5, unmounts `/mnt/app`, and writes the image to `/dev/by-name/app`.
6. On the next boot, the modified application is expected to be used. This last step was not executed.

### On-path path

The shipped UI downloads update chunks from a hard-coded vendor host over plain HTTP and then posts them to the local API. An attacker on the path between the browser and the vendor host, or a compromised vendor host, could substitute chunks. This path also ends at the same MD5-only check. It was not exercised.

No Internet-facing update service was found on the adapter; the reachable service is the local API on the AP.

## 6. Practical consequences

| Consequence | Status |
|---|---|
| Unauthenticated staging of an update archive through `/uploadappdatas` | Confirmed in the code path; not executed |
| Acceptance of an MD5 supplied in the same archive | Confirmed in the code path; not executed |
| Write of an arbitrary image to `/dev/by-name/app` | Confirmed in the code path; not executed |
| Persistence of the modified application across reboot | Inferred from the write target; not demonstrated |
| Arbitrary code execution in the application after boot | Inferred; not demonstrated |
| Exploitation through recovery mode | Code path present; not triggered |
| On-path substitution of the vendor update stream | Inferred from plain HTTP; not demonstrated |
| Compromise of a paired phone or the vehicle | Not demonstrated |
| Internet-wide exploitation | Not demonstrated; the service is on the local AP |

The final flash was not executed. No malicious image was written to the device. The table separates what the code does from what the test observed.

## 7. Validation method and status

The finding is based on static analysis of the extracted firmware:

- `UpdateServer` strings and handler logic were reviewed for the staging, extraction, MD5 comparison, unmount, and `dd` steps. The relevant string anchors are at file offsets `0x269a0` (`dd`), `0x26c24` (`tar -xvf`), and `0x26c7c` (`md5sum`).
- The shipped web UI update logic was reviewed to confirm the chunk upload and the `/requestupdate` call.
- `/sbin/UpdateServer` was compared with `bin/UpdateServer`; the SHA-256 values are identical.
- `etc/checkapp.sh` was reviewed to confirm the one-shot recovery start.

No update archive was uploaded, no `/requestupdate` request was sent, and no flash was performed. The final write was outside the executed test. Status: **statically confirmed; final flash not executed**. Confidence: **High** for the code path; the persistence and post-boot effects remain inferred.

## 8. Sanitized evidence

The private capture and analysis artifacts are not redistributed. Sanitized public excerpts, where included in this repository, belong under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/); hashes belong under [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/).

| Evidence | What it shows | Legacy reference |
|---|---|---|
| `UpdateServer` SHA-256 `aab1adf14b6439b47c337be5e6a0f6513cf4ea81fb63c36a8c5355516232009f` | Identity of the update server binary; equal to the recovery copy | `E3`, `E14`, `F3`, `F17` |
| `UpdateServer` strings at `0x269a0`, `0x26c24`, `0x26c7c` | `dd`, `tar -xvf`, and `md5sum` commands used by the update handler | `E3`, `F3` |
| `etc/checkapp.sh` | One-shot recovery start; no continuous watchdog | `E14`, `F17` |
| `/sbin/UpdateServer` | Byte-identical recovery copy of the app update server | `E14`, `F17` |
| Shipped web UI update logic | Chunk upload followed by `/requestupdate`; client-side version handling | `E3`, `F3` |

No firmware image, key, credential, or personal identifier is reproduced here. No crafted update archive is published.

## 9. Remediation

### Immediate

- Do not expose `/uploadappdatas` or `/requestupdate` without authentication. Disable remote update until an authenticity check exists.
- Add a vendor signature over the application image and verify it with a public key stored in read-only memory before any write to `/dev/by-name/app`.
- Do not accept an MD5 or any integrity value from the same archive as the image. Use a signed manifest or a value obtained over an authenticated channel.
- Use TLS with certificate validation for the vendor update channel. Do not rely on the local AP as the only boundary.

### Short-term

- Add server-side hardware and version compatibility checks. Do not rely on browser-side checks.
- Add an anti-rollback counter or a signed version floor, and reject images below it.
- Write to a spare slot, verify the image after writing, and switch only after verification. Keep a known-good recovery slot.
- Run the update service as a dedicated user with write access limited to the update staging area. Do not give the web server direct write access to the flash device.

### Long-term

- Implement A/B updates with verified boot. Sign the bootloader, kernel, and application, and provision a per-device key or a secure element.
- Treat recovery mode as a first-class update path: apply the same authentication, signature, and anti-rollback checks there.
- Add an independent review of the update and recovery flows, including fault injection and interrupted-update tests.

## 10. Disclosure status

No CVE identifier is assigned or claimed in this report. The material available for this publication contains no record of vendor notification, coordination, or a disclosure timeline, so none is asserted here. The finding is published from static analysis of the owner's device firmware. Full exploit payloads and the crafted update package are withheld from this repository and are held in the private disclosure package. If a CVE is assigned or the vendor responds, this section should be updated with the identifier and dates; nothing in this report should be read as a CVE assignment.

The final flash was not executed, and no malicious image was written to the device during the assessment.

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
