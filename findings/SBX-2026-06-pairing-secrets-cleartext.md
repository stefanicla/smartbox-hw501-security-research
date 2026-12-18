# SBX-2026-06 — Long-lived AirPlay and Bluetooth pairing secrets stored in cleartext on writable UDISK

| Field | Value |
|---|---|
| Public ID | `SBX-2026-06` |
| Title | Long-lived AirPlay and Bluetooth pairing secrets stored in cleartext on writable UDISK |
| Qualitative severity | High |
| Practical risk | AirPlay and Bluetooth identities can be copied or replaced by anyone with root or physical access; impersonation and MITM were inferred, not demonstrated. |
| CVSS v4.0 | `CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` — **6.8 (Medium on the CVSS scale; qualitative storage severity High)** |
| Validation status | Key material confirmed; abuse inferred |
| Confidence | High for storage; medium for abuse |
| Component | UDISK `Keychains/default.keychain`; `feasycom/*.tlv` |
| Affected version | rootfs `20250829` / app v126 |
| First seen | 2026-11-28 |
| CWE | [CWE-312](https://cwe.mitre.org/data/definitions/312.html) (primary); [CWE-522](https://cwe.mitre.org/data/definitions/522.html), [CWE-732](https://cwe.mitre.org/data/definitions/732.html), [CWE-359](https://cwe.mitre.org/data/definitions/359.html) (secondary) |
| EMB3D threats (TID) | TID-329, TID-108 |
| EMB3D properties (PID) | PID-12, PID-3322, PID-4113 |
| EMB3D mitigations (MID) | MID-028, MID-054, MID-033, MID-049 |
| OWASP ISTG tests | ISTG-MEM-SCRT-001, ISTG-MEM-INFO-004, ISTG-FW[INST]-INFO-001, ISTG-DES-SCRT-001 |
| LINDDUN | Identifying, Non-repudiation, Data Disclosure |
| Legacy references | F18, F19, F27, F8 |
| Public report | `findings/SBX-2026-06-pairing-secrets-cleartext.md` |

## 1. Summary

The adapter stores two classes of long-lived pairing credentials in cleartext on the UDISK partition, which is mounted read-write at `/mnt/UDISK` and has no encryption or integrity protection:

- an AirPlay pairing identity in `Keychains/default.keychain`. The value is a complete Ed25519 keypair: a 32-byte public key, a separator, and the 32-byte private seed in clear text. The keychain item is marked `kSecAttrAccessibleAlways` and `Synchronizable=true`.
- a Bluetooth pairing cache in `feasycom/*.tlv`. The main file contains five non-empty records covering two phones, including a real 16-byte BR/EDR link key that is byte-identical to the `Get Link Key` value printed in the device's `bt.log`, plus other 16-byte values consistent with additional bond keys.

The key material is confirmed. The consequences that require an adversary to use it, such as AirPlay receiver impersonation, Bluetooth phone impersonation, man-in-the-middle relay, abuse of the boot-time auto-reconnect, or decryption of past sessions, are inferred and were not demonstrated. This report does not reproduce the private seed, the link key, phone names, phone MAC addresses, or key fingerprints. Values are described by type, length, and storage location only.

## 2. Why this matters

These are not session tokens. They are long-lived identities that the adapter uses to be trusted by a phone or a controller:

- The AirPlay private seed lets its holder sign as this receiver. A controller that has stored or pinned the receiver's public key has no cryptographic way to tell a copied identity from the genuine device.
- A BR/EDR link key lets its holder authenticate as the paired phone to the adapter, and lets the adapter authenticate to the phone, for new connections using the same bond. Classic Bluetooth link keys also participate in link-encryption key derivation; decryption of a captured session additionally requires the randoms exchanged for that session.

Because UDISK is writable, the same access also permits replacement rather than only copying: an attacker with root can substitute their own AirPlay identity or inject or modify Bluetooth bond records, then wait for future connections. No integrity mechanism was observed that would detect such a change.

The realistic impact is bounded by access. Reading or replacing the files requires root on the device, physical flash access, or an ADB root shell. Root is already obtainable through the confirmed `/getlogs` command injection (`SBX-2026-01`), and the UDISK image was in fact read with that level of access during the assessment. The finding does not show that a phone or vehicle was compromised, that traffic was decrypted, or that an impersonation was performed.

## 3. Technical root cause

### 3.1 Storage location

The partition map places UDISK on `mtd8`, a 1 MiB JFFS2 filesystem mounted read-write at `/mnt/UDISK`. Runtime mount output confirms the read-write mount. The same partition holds settings, the keychain, the Bluetooth cache, and logs. JFFS2 is a plain filesystem: it provides no confidentiality and no cryptographic integrity. The extracted copies of the relevant files are mode `0644`; on-device ownership and modes were not verified.

### 3.2 AirPlay pairing identity

`Keychains/default.keychain` is a 633-byte Apple binary property list containing one `kSecClassGenericPassword` item. Its parsed metadata is:

| Attribute | Value |
|---|---|
| Service | `AirPlay Pairing Identity` |
| Label | `AirPlay Pairing Identity: <identity UUID>` |
| Account | `<identity UUID>` (redacted) |
| Access group | `com.apple.airplay.pairing` |
| Accessibility | `kSecAttrAccessibleAlways` (the weakest class) |
| Synchronizable | `true` |
| Type | `0x41504964` (`APId`, AirPlay Identity) |
| Value data | 129 ASCII bytes: 64 hex characters, `+`, 64 hex characters |

The 129-byte value decodes to a 32-byte Ed25519 public key on the left and a 32-byte Ed25519 private seed on the right. Deriving the public key from the private seed produces the stored public key byte for byte. The format is therefore a complete long-term pairing identity, not an encrypted blob or a generic secret.

`kSecAttrAccessibleAlways` means the item is not protected by device lock state on Apple platforms. `Synchronizable=true` marks it as eligible for synchronisation or backup. On this embedded keychain shim the practical sync behaviour is unknown, but the item is deliberately marked for propagation, which is inappropriate for a long-term private key.

The firmware contains the expected AirPlay pairing primitives (`ed25519_make_key_pair_ref`, `ed25519_sign_ref`, `ed25519_verify_ref`, `curve25519_donna`, `PairingSessionExchange`, `PairingSessionDeriveKey`) and the same `com.apple.airplay.pairing` access group. This corroborates that the stored identity is the one used by the AirPlay path.

### 3.3 Bluetooth pairing cache

`feasycom/<dongle-bt-mac>.tlv` is 1,552 bytes. It starts with the magic `ZABT\0\0\0\0` and contains `BTL` records (3-byte magic, one-byte type, 32-bit big-endian payload length) and `SMER`/`SMIR` records (4-byte magic, 32-bit big-endian length). Parsing gives:

- five non-empty `BTL` records (two of type `0x0f`, three of type `0x0e`);
- two empty `BTL` records;
- one 16-byte `SMER` and one 16-byte `SMIR` record.

The per-device records contain a record index, a 6-byte phone Bluetooth MAC, a 16-byte high-entropy value, a two-byte unknown trailer, a length field, and a NUL-terminated phone name. The file covers two distinct phones. It contains three distinct 16-byte key values. The value in one record is byte-identical to the `Get Link Key` value printed three times in `bt.log`; that confirms at least one real BR/EDR link key. The other two values are consistent with additional bond keys but were not independently confirmed. `SMER` and `SMIR` are also 16 bytes of high-entropy data whose purpose is unknown.

`feasycom/bt_info` is a 256-byte length-prefixed TLV containing only the dongle's own Bluetooth MAC, name, and configuration bytes. The 8-byte `<other-bt-mac>.tlv` is an empty `ZABT` header with no records. Neither file carries a credential.

### 3.4 Why the design is weak

The application needs the keys at runtime, so it stores them where it can read them. No device-bound wrapping, secure-element storage, or integrity protection was observed, and on-device ownership and permissions were not verified. The extracted copies are mode `0644`. The AirPlay item is additionally marked always-accessible and synchronisable. The Bluetooth cache is a vendor-defined plaintext TLV with no authentication. The result is that any root read of UDISK yields the credentials, and any root write can replace them.

## 4. Preconditions and attack path

### 4.1 Preconditions

- Root on the device, physical access to the flash, or an ADB root shell. Reading the UDISK partition through the confirmed root command injection satisfies this precondition.
- For impersonation or relay, a victim controller or phone that still trusts the copied identity or bond.

### 4.2 Paths

1. **Remote, through the device's own AP.** Join the AP with the product-wide default WPA2 passphrase (`SBX-2026-04`), use the unauthenticated local API (`SBX-2026-03`), and execute a command as root through `/getlogs` (`SBX-2026-01`). Read `Keychains/default.keychain` and `feasycom/*.tlv`. This chain was exercised for the read-only dumps; the key extraction itself is a direct file read.
2. **USB or physical.** If ADB becomes reachable (`SBX-2026-05`), the root shell can read the same files. Alternatively, direct flash or UDISK access yields them.
3. **Bluetooth proximity.** With a cached link key and a spoofed phone address, an attacker is positioned to answer the adapter's boot-time auto-connect to the last phone. The adapter logs auto-connect activity and reads stored link keys at boot. This abuse was not tested.
4. **AirPlay network.** A copied receiver identity allows signing as the receiver. Combined with mDNS spoofing, it could redirect a controller that expects the genuine device. This was not tested.

### 4.3 What the keys do not do

- The AirPlay identity signs; it does not by itself decrypt past AirPlay traffic. Session keys are derived through Curve25519 ECDH.
- A Bluetooth link key supports new connections under the same bond. Decrypting a past captured session additionally requires the randoms exchanged for that session.
- Reuse of the AirPlay identity by the HomeKit path is unverified.

## 5. Practical consequences

### Demonstrated

- `default.keychain` is an Apple binary plist with the AirPlay pairing metadata above.
- The 129-byte value contains a valid Ed25519 public key and the matching private seed in clear text; the derivation check passes.
- The item is marked `kSecAttrAccessibleAlways` and `Synchronizable=true`.
- `feasycom/*.tlv` parses as a `ZABT` container with five non-empty records covering two phones.
- One 16-byte value is byte-identical to the runtime `Get Link Key` value in `bt.log`, confirming a real BR/EDR link key.
- UDISK is mounted read-write and has no encryption or integrity layer.
- The UDISK image was read during the assessment through root access obtained from the `/getlogs` command injection.

### Inferred or not demonstrated

- AirPlay receiver impersonation or pairing-trust abuse using the copied private seed.
- Bluetooth phone impersonation, man-in-the-middle relay, or abuse of the boot-time auto-reconnect.
- Decryption of past AirPlay or Bluetooth sessions. Not claimed.
- Replacement of the keychain or bond records to persist a man-in-the-middle position.
- Any compromise of a phone, a vehicle, or a third-party service.
- Whether the AirPlay identity is shared with HomeKit.
- Whether a factory reset deletes the keychain and the Bluetooth cache.

## 6. Validation method and status

**Static parsing.** The keychain was parsed as an Apple binary property list. The 129-byte value was split at the `+` separator, each half was decoded from hex, and the Ed25519 private-to-public derivation was checked with a standard cryptographic library. The TLV file was parsed record by record; the container magic, record types, lengths, and per-record fields were checked for internal consistency. The confirmed link key was compared byte for byte with the `Get Link Key` lines in `bt.log`. No raw value was published.

**Runtime corroboration.** The mount table shows UDISK as JFFS2 read-write. The UDISK image was obtained with read-only `dd` commands issued through the root command channel. The extracted image matches the original dump hash in the private workspace.

**Status.** Key material confirmed; abuse inferred.

**Limitations.** On-device file modes and ownership were not verified. The purpose of the two-byte TLV trailer, the `u32` field with value 5, the six zero bytes, and the `SMER`/`SMIR` values is unknown. Why one phone has two distinct 16-byte values is also unknown. No impersonation, relay, or decryption test was performed.

## 7. Sanitized evidence

Public evidence paths are reserved under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/) and [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/). Original keychain and TLV files are withheld under the P2/P3 classes described in [`../evidence/README.md`](../evidence/README.md). No seed, link key, MAC address, phone name, or key fingerprint is reproduced.

| Legacy ID | What it supports | Provenance (workspace-relative package) |
|---|---|---|
| F18 | AirPlay pairing identity, Ed25519 private seed in clear, weak accessibility | `01-extracted/udisk/Keychains/default.keychain`; `notes/keychain-bt-cache.md` |
| F19 | Real BR/EDR link key and bond records for two phones | `01-extracted/udisk/feasycom/`; `03-dynamic/device-logs/bt.log` |
| F27 | UDISK is writable and has no integrity protection | `03-dynamic/live-capture/rootfs-recon-20261128-191950/mounts.txt` |
| F8 | Phone identifiers are also present in settings and logs | `01-extracted/udisk/boxsettings.ini`; device logs (values redacted) |

### Asset table

| Asset | Type | Length | Storage | Protection observed |
|---|---|---|---:|---|
| AirPlay pairing identity | Ed25519 keypair: public key plus private seed | 32 B public + 32 B private seed, encoded in a 129 B ASCII value | `/mnt/UDISK/Keychains/default.keychain` | None. Cleartext; `AccessibleAlways`; `Synchronizable=true`; file stored on writable JFFS2 |
| AirPlay item metadata | Service, account label, access group, type | UUID and fixed strings (redacted) | Same plist | None beyond filesystem access |
| BR/EDR link key | Symmetric link key | 16 B | `feasycom/<dongle-bt-mac>.tlv`, type `0x0e` record | None. Cleartext vendor TLV |
| Additional bond keys (inferred) | Symmetric key material | 16 B each (two values) | Same TLV | None. Purpose not fully confirmed |
| `SMER` / `SMIR` | Unknown high-entropy values | 16 B each | Same TLV | None. Purpose unknown |
| Phone names and Bluetooth addresses | Personal identifiers | 13 B and 19 B names; 6 B addresses | TLV records; `boxsettings.ini`; logs | None. Values redacted here |
| Dongle Bluetooth identity | Local MAC, name, configuration | 256 B file | `feasycom/bt_info` | None. Not a credential |

### Key storage and access path

```mermaid
flowchart TD
  subgraph FLASH["SPI NOR flash partitions"]
    RO["rootfs: squashfs, read-only"]
    RD["rootfs_data: JFFS2, read-write, overlay upper"]
    APP["app: squashfs, read-only"]
    UD["UDISK: JFFS2, read-write, mounted at /mnt/UDISK"]
  end
  UD --> KC["Keychains/default.keychain"]
  UD --> FT["feasycom/*.tlv"]
  UD --> BI["feasycom/bt_info"]
  UD --> LG["logs/app.log"]
  KC --> K1["AirPlay Pairing Identity<br/>32 B Ed25519 public key<br/>32 B private seed in clear"]
  FT --> K2["16 B BR/EDR link key<br/>plus inferred bond keys and phone records"]
  BI --> K3["Dongle Bluetooth identity and config only"]
  LG --> K4["Phone and network identifiers<br/>see SBX-2026-09"]
  P["Root via getlogs RCE,<br/>ADB if reachable, or physical flash"] -->|"read or replace"| UD
  K1 --> I1["Inferred: receiver impersonation<br/>and pairing-trust abuse"]
  K2 --> I2["Inferred: phone impersonation<br/>and auto-reconnect abuse"]
```

## 8. Remediation

### Immediate

- Move the AirPlay identity and Bluetooth bond keys off the plaintext UDISK. If they must remain on the device, encrypt them with a key held outside UDISK, in a secure element, TEE, or OTP-backed store.
- Set the keychain item to `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` and `Synchronizable=false`, and enforce `0600` on the file and `0700` on `Keychains/` and `feasycom/`.
- Remove `Get Link Key`, phone names, phone addresses, and the AP passphrase from production logs and from the downloadable log bundle (`SBX-2026-09`).
- Treat already-deployed units as potentially exposed: rotate the AirPlay identity and clear Bluetooth bonds after an update, and provide a user-visible revoke or forget-devices action.

### Short-term

- Add integrity protection for the keychain and Bluetooth cache, such as an HMAC or signature verified with a device-bound key, and fail closed if verification fails.
- Regenerate the AirPlay identity and erase all bonds on factory reset. Verify that the reset deletes the files and does not leave recoverable data in JFFS2.
- Require user confirmation for new pairs, avoid silent auto-connect to stored addresses, and provide per-device revocation on unpair.
- Investigate whether the AirPlay identity is shared with the HomeKit path; if it is, separate the keys.
- Bind the identity to the device so a copied file cannot be used on another unit, and use per-device identities rather than shared provisioning material.

### Long-term

- Use a hardware-backed keystore for all long-lived credentials, with the private key non-exportable.
- Encrypt and authenticate non-volatile storage, and enable verified boot so a modified key store or overlay is detected (`SBX-2026-07`).
- Design the pairing lifecycle around explicit user consent, revocation, and secure erasure.
- Review the factory provisioning process so that no private key is written to an otherwise erased writable partition.

## 9. Disclosure status

No CVE ID was assigned in the source material. No vendor response or coordinated disclosure timeline is recorded in this repository. The finding is published without the private artifacts. Raw key material, phone identifiers, and link keys remain withheld; the repository publishes only types, lengths, storage locations, and the sanitized structure of the files.

## 10. References

- [CWE-312: Cleartext Storage of Sensitive Information](https://cwe.mitre.org/data/definitions/312.html)
- [CWE-522: Insufficiently Protected Credentials](https://cwe.mitre.org/data/definitions/522.html)
- [CWE-732: Incorrect Permission Assignment for Critical Resource](https://cwe.mitre.org/data/definitions/732.html)
- [CWE-359: Exposure of Private Personal Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/359.html)
- [RFC 8032: EdDSA for Ed25519](https://www.rfc-editor.org/rfc/rfc8032)
- [Bluetooth Core Specification](https://www.bluetooth.com/specifications/specs/)
- [Apple Platform Security](https://support.apple.com/guide/security/welcome/web)
- [MITRE EMB3D](https://emb3d.mitre.org/); see [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md)
- [CVSS v4.0 specification](https://www.first.org/cvss/v4.0/); see [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md)
- [OWASP IoT Security Testing Guide](https://owasp.org/www-project-iot-security-testing-guide/); see [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md)
- [LINDDUN privacy threat modeling](https://linddun.org/); see [`../mappings/linddun.md`](../mappings/linddun.md)
- Repository data: [`../data/findings.csv`](../data/findings.csv), [`../data/references.csv`](../data/references.csv)
- Legacy analysis: `notes/keychain-bt-cache.md` (private workspace, not published)

## 11. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version for the SmartBox HW501 research repository. |
