# Sanitized evidence

Everything in this directory is a sanitized derivative. It is not a raw capture,
log, firmware image, or key file.

## What the excerpts are

- Short, manually selected summaries or structure notes that support a finding.
- Identifiers replaced with typed placeholders such as `<PHONE_BT_MAC>`,
  `<AP_BSSID>`, `<HOST_WIFI_IP>`, `<DEVICE_SERIAL>`, `<PRIVATE_KEY_SEED>`,
  `<AES_KEY>`, and `<ROOT_HASH>`.
- No raw AES keys, AirPlay seed, Bluetooth link keys, root password hash, phone
  names/MACs, BSSIDs, host Wi-Fi UUID/IPs, private paths, or session metadata.

## What the hashes are

`hashes/firmware-sha256.txt` and `hashes/analyzed-binaries-sha256.txt` contain
public SHA-256 values for the firmware containers and analyzed binaries. They
are hashes only; the files themselves are not redistributed.

## Verify

```sh
python3 scripts/verify_hashes.py evidence/sanitized/hashes/firmware-sha256.txt
python3 scripts/verify_hashes.py evidence/sanitized/hashes/analyzed-binaries-sha256.txt
```

The `evidence/evidence-index.csv` file records the SHA-256 of every excerpt in
this directory, the finding it supports, its legacy private reference, and an
opaque `PRIV-###` origin. The mapping from `PRIV-###` to a private path is kept
outside this repository.

## Important notes

- The 305,152-byte log bundle is described in `log-bundle-summary.txt`. The raw
  bundle is withheld because it contains the AP passphrase, phone identifiers,
  and a link key.
- The AirPlay and Bluetooth excerpts describe structure and length only. They do
  not reproduce key bytes.
- The packet-capture excerpts are summaries. The raw pcaps are withheld because
  they contain host and phone identifiers.
- The default AP passphrase is named in `SBX-2026-04` because the finding is
  about a product-wide default, not a user secret. No other credential is
  reproduced.

## Review rule

A file is added here only after a manual review confirms that it contains no
P2/P3 value and that its placeholders are unambiguous. The review is recorded in
the private register, not in this public directory.
