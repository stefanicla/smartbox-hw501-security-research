# Evidence

This directory contains sanitized evidence, not the private research workspace.
The original firmware, dumps, logs, captures, and key material remain in the
private workspace.

## Publication classes

| Class | Content | Decision |
|---|---|---|
| **P0 public** | Device model, firmware version, public hashes, public artifact names, sanitized excerpts, diagrams | Publish. |
| **P1 public with redaction** | Command outputs, configuration excerpts, selected log lines, U-Boot variables | Publish only after line selection and placeholder substitution. |
| **P2 withheld** | Raw firmware, rootfs, kernel, U-Boot, full logs, pcaps, keychain, TLVs, `etc/shadow`, `private.bin`, `boxsettings.ini`, vendor binaries, virtual environments, session logs | Never commit. Reference by opaque `PRIV-###`. |
| **P3 never publish** | AirPlay private seed, Bluetooth link keys, raw AES keys, root password hash, phone names/MACs, BSSIDs, host Wi-Fi UUID/IPs, private session metadata | Never commit or quote. Do not publish hashes of low-entropy secrets. |

## Placeholder vocabulary

Sanitized excerpts use typed placeholders:

`<PHONE_BT_MAC>`, `<AP_BSSID>`, `<HOST_WIFI_IP>`, `<DEVICE_SERIAL>`,
`<PRIVATE_KEY_SEED>`, `<AES_KEY>`, `<ROOT_HASH>`, `<LAB_NETWORK>`,
`<HOST_WIFI_PROFILE>`.

The replacement is deliberate: a reader should know what kind of value was
removed, not be able to reconstruct it.

## What is published

- SHA-256 hashes of firmware and analyzed binaries.
- Selected command outputs that prove a finding, with identifiers removed.
- Sanitized configuration excerpts.
- Packet counts, protocol summaries, and observed/unobserved tables.
- Original diagrams and charts.

## What is withheld

- Complete firmware images, raw flash/memory dumps, extracted filesystems.
- Complete decompiled code or vendor SDKs.
- Raw logs and pcaps (they contain phone, host, and network identifiers).
- Pairing keys, the AirPlay seed, AES keys, the root hash, and device-unique
  identifiers.
- AI conversation histories and session logs.

## The default AP passphrase

The product-wide default WPA2 passphrase is named in `SBX-2026-04` because the
finding is about that shared default, not about a user's private network. It is
not a device-specific secret. No other credential is reproduced. If the
publication decision changes, replace it with `<DEFAULT_AP_PSK>` and update the
finding consistently.

## Evidence index

`evidence-index.csv` links each public evidence item to:

- the finding(s) it supports,
- the legacy private reference (`F*`/`E*`),
- an opaque private origin (`PRIV-###`),
- the sanitized path and its SHA-256,
- the collection date, tool, validation status, and publication decision.

The `PRIV-###` → private path/hash register is kept outside this repository.

The findings preserve the legacy `E1`–`E35` identifiers from the private audit.
The public index uses `E-001`–`E-027`; its `legacy_ref` column maps a public item
back to the legacy identifier. The 2026-12-06 validation pass added `E-023`–
`E-027` for the runtime, API, mDNS, USB/ADB, and boot-configuration checks.

## Chain of custody

The private workspace keeps the original files read-only with `SHA256SUMS`.
Sanitized excerpts are new files, not copies with redactions applied in place.
Each excerpt's hash is recorded after sanitization. The private register records
the transform. No original file is modified.

## Verification

```sh
python3 scripts/verify_hashes.py
python3 scripts/check_publication.py
gitleaks detect --source . -v
```

A sanitized excerpt is published only after a manual review confirms that it
contains no P2/P3 value and that its placeholders are unambiguous.
