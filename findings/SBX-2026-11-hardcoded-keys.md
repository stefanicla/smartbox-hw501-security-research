# SBX-2026-11 — Hardcoded Bluetooth/licensing AES keys and predictable local PIN

## 1. Header

| Field | Value |
|---|---|
| Public ID | `SBX-2026-11` |
| Title | Hardcoded Bluetooth/licensing AES keys and predictable local PIN |
| Qualitative severity | `Medium` |
| CVSS v4.0 | **Not scored.** The keys are confirmed, but the network send and the PIN default are not. A score would overstate the validated path. See [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md). |
| Validation status | `Keys statically confirmed; PIN inferred; send not demonstrated` |
| Confidence | `Medium` |
| Component | `blueware / CPAAProxyEx` |
| Affected version | `BT stack ZA_NAS_BT01 V2.7.2 20250611 / app v126` |
| First seen | `2026-11-28` |
| CWE | Primary `CWE-798`; secondary `CWE-321, CWE-1392` |
| EMB3D threats (TID) | `TID-328, TID-311` |
| EMB3D properties (PID) | `PID-3322, PID-3321, PID-33` |
| EMB3D mitigations (MID) | `MID-033, MID-028, MID-043, MID-044` |
| ISTG tests | `ISTG-DES-CRYPT-001, ISTG-DES-SCRT-001, ISTG-WRLS-CRYPT-001` |
| LINDDUN | `Identifying, Data Disclosure` |
| Legacy references | `F15, F7, F14` |
| Supporting evidence IDs | E7, E16, E17 |
| Public report | `findings/SBX-2026-11-hardcoded-keys.md` |

The AES key values are deliberately not reproduced. They are described by role,
algorithm, and location only. See
[`../evidence/README.md`](../evidence/README.md) for the P3 redaction policy.

## 2. Plain-English summary

The Bluetooth daemon `blueware` contains two hardcoded AES-128 keys. One key is
used by `blueware` only, to build a JSON authentication envelope. The other key
is shared with `CPAAProxyEx` and is used for a local AT-style authentication
handshake between the Bluetooth module and the host application. Both keys are
shipped in the firmware. Anyone who obtains the firmware can recover them.

The firmware also contains a `LOCAL_PIN` configuration value. When the value is
empty, the code falls back to a default of `0000`. That fallback is inferred from
a value table in the binary; it was not confirmed to be active at runtime.

The code contains an HTTP client and a JSON POST builder for
`http://49.234.37.233:8000/auth_request`, using AES-128-ECB. However, the
observed runtime frame is a local AT frame of the form
`+AUTHREQ=<MAC><64 hex>`, not the JSON envelope. The JSON dispatch is not
demonstrated. Cross-unit cloning and credential theft were not achieved.

## 3. Why this matters

- **Static keys break the authentication boundary.** A key that is embedded in
  the firmware and shared between components is not a secret once the firmware
  is available. An attacker can compute or decrypt values that the device
  treats as authenticated.
- **ECB mode leaks structure.** AES-128-ECB encrypts each 16-byte block
  independently. Identical plaintext blocks produce identical ciphertext
  blocks, so repeated empty fields or repeated structures are visible even
  without the key. The implementation uses no IV and no chaining.
- **One recovery affects two components.** The shared AT-auth key is present in
  both `blueware` and `CPAAProxyEx`, so a single firmware extraction exposes
  the key used on both sides of the local handshake.
- **The PIN fallback weakens local pairing.** If the `0000` default is active,
  a nearby attacker can attempt the small PIN space. The evidence does not
  confirm that the default is used at runtime.

The impact is conditional. The finding is a confirmed key-management weakness
with an inferred PIN and an undemonstrated network send, not a demonstrated
cross-unit clone or credential theft.

## 4. Technical root cause

### Hardcoded AES keys

`blueware` contains two 16-byte ASCII keys in `.rodata`:

- a **JSON-envelope key**, used only by `blueware` to encrypt the JSON payload
  built for the vendor authentication endpoint;
- a **shared AT-auth key**, present in both `blueware` and `CPAAProxyEx`, used
  for the local `+AUTHREQ` / `AT+AUTHRSP` handshake.

The AES wrapper rejects lengths that are not a multiple of 16, iterates over
16-byte blocks, and uses mode 0 for the observed calls. There is no IV and no
chaining, so the construction is AES-128-ECB. The code also contains base64 and
hex encoders.

The JSON builder constructs fields named `user_name`, `user_passkey`, `bt_mac`,
`wifi_mac`, `cpu_id`, `flash_id`, `sn_id`, `other_id`, and `random_id`. In this
build, `wifi_mac`, `cpu_id`, `flash_id`, and `sn_id` are literal empty-string
stubs. `bt_mac` is the real Bluetooth MAC. `random_id` is generated with
`srand(time(NULL) + counter)` and `rand()`, which is not a cryptographic
random generator.

The builder encrypts the zero-padded JSON with the JSON-envelope key, appends a
16-byte random value, encrypts again, and base64-encodes the result. It then
clears the base64 buffer and rebuilds it as the 12-hex MAC followed by the hex
of a 32-byte AES blob. That second layout matches the observed runtime
`+AUTHREQ` frame. The JSON envelope is therefore built and then overwritten
inside the same function before the only observed callback. Whether the JSON is
ever sent by a different path is unresolved.

### Predictable local PIN

`blueware` contains a `LOCAL_PIN` configuration key and a value table whose
default is `0000`. The default is used when the configuration value is empty.
This is a static inference from the table; no runtime observation shows the PIN
in use, and no pairing attempt with `0000` was performed.

### Related hardening concern

`blueware` has a `system()` wrapper that formats into a 4096-byte stack buffer
and calls `system()`. One confirmed format/argument pair is `chmod 777 %s` with
a PTY slave path. That is a local permission weakness: it makes PTY devices
world-writable. A command-injection risk exists anywhere a format argument is
attacker- or configuration-controlled, but no externally reachable injection
was proven. This is recorded as hypothesis `H-02` in
[`negative-results.md`](negative-results.md), not as a confirmed exploit.

CWE-798 (use of hardcoded credentials) is the primary mapping. CWE-321 (use of a
hardcoded cryptographic key) and CWE-1392 (use of default credentials) are
secondary.

### 4.1 Key-usage table

| Component | Key type | Algorithm / mode | Transport | Trigger status |
|---|---|---|---|---|
| `blueware` | AES-128 JSON-envelope key (blueware-only) | AES-128-ECB, no IV, no chaining | Plaintext HTTP POST builder for `http://49.234.37.233:8000/auth_request` | Built in code; HTTP JSON dispatch not demonstrated |
| `blueware` + `CPAAProxyEx` | AES-128 shared AT-auth key | AES-128-ECB, no IV, no chaining | Local UART/AT frame between the Bluetooth module and the host (`+AUTHREQ` / `AT+AUTHRSP`) | Observed at Bluetooth-stack startup, about 6–7 s after boot and before a phone connects; the exact AUTHRSP arithmetic was not fully recovered |
| `blueware` | `LOCAL_PIN` default `0000` (not a cryptographic key) | Numeric PIN | Local Bluetooth pairing | Inferred from a value table; not confirmed active at runtime |
| `blueware` | `random_id` generator (not a key) | `rand()`-based 16-character alphanumeric string | Part of the JSON envelope and the appended 16-byte block | Built in code; not a CSPRNG; the same value is reused as the appended block |

A hardcoded MAC string also exists in `CPAAProxyEx` near the CarPlay control
code. It is an identifier, not a key, and is not reproduced here.

## 5. Preconditions and attack path

**Preconditions**

- For key recovery: access to the firmware image, a flash dump, or a root
  context on the device.
- For local AT-auth abuse: the ability to observe or inject the local
  module/host UART traffic, or a cloned module that uses the shared key.
- For PIN abuse: the `0000` default must be active, and the attacker must be
  within Bluetooth pairing range.
- For network abuse of the JSON envelope: the JSON path must actually be
  dispatched, and the attacker must be able to reach or impersonate the vendor
  endpoint. Neither was demonstrated.

**Attack path (inferred, not demonstrated end to end)**

1. Obtain `blueware` and `CPAAProxyEx` from the firmware.
2. Recover the two static AES keys and the default PIN from the binaries.
3. In principle, decrypt or compute JSON envelopes, or compute a valid local
   AT authentication response.
4. If the PIN default is active, attempt local Bluetooth pairing with `0000`.
5. Cross-unit cloning, credential theft, and impersonation would require
   additional steps that were not performed.

The observed runtime handshake is local: `+APPAUTH=<MAC>,0` →
`+AUTHREQ=<MAC><64 hex>` → `AT+AUTHRSP=<64 hex>` → `+APPAUTH=<MAC>,1`. The
challenge is 76 hex characters: a 12-hex (6-byte) MAC prefix followed by 64 hex
characters (32 bytes). The response is 64 hex characters (32 bytes). This is a
module/host authentication exchange, not a phone-pairing link key.

## 6. Practical consequences

### Demonstrated

- Two AES-128 keys are present in `blueware`; one is also present in
  `CPAAProxyEx`.
- The observed AES construction is AES-128-ECB with no IV and no chaining.
- The JSON field names, the plaintext HTTP client, and the authentication
  endpoint are present in the binary.
- The `LOCAL_PIN` value table contains a `0000` default.
- The runtime logs show the local `+APPAUTH` / `+AUTHREQ` / `AT+AUTHRSP`
  sequence at Bluetooth-stack startup.
- The 32-byte `+AUTHREQ` body was identical in 27 of 28 boots in the analysed
  log, which is consistent with a static-key construction. A replay weakness is
  inferred from that repetition; it was not demonstrated.

### Inferred or not demonstrated

- **The `0000` PIN is active at runtime.** The default comes from a static
  value table; no runtime PIN use or pairing attempt was observed.
- **Whether the HTTP JSON was sent.** Not demonstrated: the code builds the
  JSON envelope but overwrites it with the MAC+hex blob before the observed
  callback. No HTTP POST to the vendor endpoint appears in the logs or in the
  network captures.
- **The sources of `user_name`, `user_passkey`, and `other_id`.** These values
  are loaded through instructions that were not fully decoded; their origin is
  unresolved.
- **The exact AUTHRSP verification arithmetic.** The shared key is consistent
  with the handshake, but the full computation was not recovered.
- **Cross-unit cloning, credential theft, or phone impersonation.** None was
  achieved.
- **The `system()`/`chmod 777` PTY issue.** The helper is real, but external
  reachability of an injection was not proven (`H-02`).

## 7. Validation method and status

- **Static:** string and disassembly analysis of `blueware` and `CPAAProxyEx`;
  key locations, AES wrapper, JSON builder, HTTP client, config keys, and the
  `LOCAL_PIN` table were identified.
- **Runtime cross-check:** `bt.log` and `app.log` show the `+APPAUTH`,
  `+AUTHREQ`, and `AT+AUTHRSP` frames, their lengths, and their startup timing.
- **No dynamic key use:** no key was used to encrypt, decrypt, or authenticate
  a live exchange; no network capture of the JSON POST exists.
- **No PIN test:** no pairing attempt with `0000` was made.

**Status:** keys statically confirmed; PIN inferred; send not demonstrated.
Confidence: medium.

## 8. Sanitized evidence

Public references:

- [`../docs/network-analysis.md`](../docs/network-analysis.md) — external
  endpoints and the browser-driven versus device-initiated distinction.
- [`../data/findings.csv`](../data/findings.csv) — `SBX-2026-11` row and
  mapping fields.
- [`../evidence/README.md`](../evidence/README.md) — P3 redaction policy.
- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — CWE-798, CWE-321,
  CWE-1392.
- [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md) — TID-328 and
  TID-311.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — ISTG crypto and
  secret-access tests.
- [`../mappings/linddun.md`](../mappings/linddun.md) — Identifying and Data
  Disclosure.

The following are deliberately not reproduced: the two AES key values, the raw
`+AUTHREQ`/`AUTHRSP` byte strings, any key-derivation material, and any personal
identifier. They are described by role, length, and function only. The
underlying binaries are private workspace material.

Legacy identifiers are preserved for traceability: **F15** (hardcoded AES keys
and inferred default PIN), **F7** (Bluetooth auth endpoint and AES envelope),
**F14** (`system()` / `chmod 777` PTY helper). Supporting evidence IDs: **E7**
(auth endpoint and keys), **E16** (BT cache/key material), **E17** (PIN
inference and root hash context).

## 9. Remediation

### Immediate

- Remove the hardcoded AES keys from the firmware. Provision a unique key per
  device in a secure element, TEE, or OTP-backed store.
- Replace AES-128-ECB with an authenticated construction that uses a random
  IV/nonce and an integrity tag (for example AES-GCM), or a reviewed protocol.
- Use TLS for the vendor authentication endpoint; do not send an encrypted
  envelope over plaintext HTTP.
- Remove the `0000` PIN fallback. Require a user-set PIN or an explicit pairing
  confirmation, and rate-limit pairing attempts.

### Short-term

- Rotate the keys through a trusted update path and treat already-deployed
  devices as exposed.
- Add replay protection to the local authentication handshake (nonce,
  timestamp, or challenge freshness) and verify it with a per-device key.
- Disable the JSON-envelope path if it is unused, or document and test it if it
  is required.
- Audit every `system()` format/argument pair, especially `chmod 777 %s` on PTY
  paths; avoid a shell for `chmod` and use the file API with the minimum
  required permissions.

### Long-term

- Establish a key-management lifecycle: generation, provisioning, rotation,
  revocation, and secure deletion.
- Do not ship shared secrets in firmware. Treat the firmware image as public.
- Review the authentication protocol design, including the module/host
  handshake and the vendor JSON flow.
- Add unit and integration tests that fail if a static key or default PIN is
  reintroduced.

## 10. Disclosure status

No CVE was assigned. The key values are withheld and are not published. This
document is the public disclosure record in this repository. The available
evidence does not record a vendor notification date or response; none should be
inferred.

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
| 2026-12-06 | Initial public version. Keys confirmed statically; PIN and network send left explicitly unconfirmed. |
