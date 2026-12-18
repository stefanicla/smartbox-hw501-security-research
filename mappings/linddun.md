# LINDDUN privacy assessment

LINDDUN is a privacy threat-modeling framework. Its seven threat types form the
acronym: **Linking, Identifying, Non-repudiation, Detecting, Data Disclosure,
Unawareness, Non-compliance**.

This assessment uses LINDDUN at the category level. It does not invent numeric
threat identifiers; LINDDUN's published threat trees are the reference, and the
categories below are the level at which the evidence supports a mapping.

## What the device holds

| Data element | Where it lives | Observed? | Notes |
|---|---|---|---|
| AP passphrase and SSID/BSSID | `hostapd.conf`, application strings, `app.log` | Yes | Product-wide default passphrase; logs include network identifiers. |
| Device identifiers (chip ID, model, serial-like values) | Logs, settings, mDNS TXT keys | Partly | Log values observed; mDNS TXT values not observed. |
| Phone Bluetooth name and MAC | `bt.log`, `boxsettings.ini`, BT cache | Yes | Personal identifiers; redacted from public evidence. |
| Bluetooth link key and bond records | UDISK `feasycom/*.tlv` | Yes | Long-lived credential; contents withheld. |
| AirPlay pairing identity (Ed25519) | UDISK `Keychains/default.keychain` | Yes | Private seed stored in clear; contents withheld. |
| Vehicle details entered in the log form | Browser form / log bundle | Yes, if the user fills it | The form accepts brand/model/year/problem text. |
| Activation metadata (CPU ID, MFi ID, OS version, timestamp) | Static request builder in `CPAAProxyEx` | Static only | No activation request observed; unit already licensed. |
| Bluetooth auth metadata (user name, passkey, MACs, IDs) | Static request builder in `blueware` | Static only | HTTP JSON dispatch not demonstrated; local `AUTHREQ` observed. |

## LINDDUN matrix

| Data flow / finding | Linking | Identifying | Non-repudiation | Detecting | Data Disclosure | Unawareness | Non-compliance | Rationale |
|---|---|---|---|---|---|---|---|---|
| `SBX-2026-09` log bundle | ● | ● | ○ | ● | ● | ● | ● | MACs, BSSIDs, phone name/MAC and chip ID link records and identify the user's phone and network. The bundle is downloadable from the AP and can be uploaded by the user. Retention is unknown. |
| `SBX-2026-06` AirPlay identity | ○ | ● | ● | ○ | ● | ● | ○ | The receiver identity can be copied and used to impersonate the adapter. The private seed is stored in clear; abuse was not demonstrated. |
| `SBX-2026-06` Bluetooth link keys | ○ | ● | ● | ○ | ● | ● | ○ | Bond records identify paired phones and can support impersonation if extracted. |
| `SBX-2026-04` default AP passphrase | ○ | ● | ○ | ● | ○ | ● | ○ | The AP is discoverable and joinable with a shared default, so the user's presence can be detected and the network identified. |
| `SBX-2026-12` mDNS advertisement | ○ | ● | ○ | ● | ○ | ● | ○ | Service names and TXT keys may disclose the model and identifiers to anyone on the local link. TXT values were not observed. |
| `SBX-2026-11` static keys | ○ | ● | ○ | ○ | ● | ● | ○ | Shared keys could correlate units or support cloning; the network send was not demonstrated. |
| Activation endpoint (`S-01`) | ○ | ● | ○ | ○ | ● | ● | ○ | CPU ID, MFi ID and OS version are built into an activation request. No request was observed because the unit was licensed. |
| Bluetooth auth endpoint (`S-02`) | ○ | ● | ○ | ○ | ● | ● | ○ | The code builds a JSON payload with user name, passkey, MACs and IDs. The HTTP dispatch was not demonstrated. |

**Legend:** ● = applicable; ○ = not a primary concern for this flow. The table
is a qualitative judgement, not a score.

## Observed versus potential

- **Observed collection/storage:** logs contain the AP passphrase, SSID/BSSID,
  phone name/MAC and chip ID; UDISK contains the AirPlay identity and Bluetooth
  bond records; the log bundle is downloadable.
- **Potential transmission:** the UI can upload the log bundle to a vendor
  endpoint; the activation and Bluetooth auth endpoints are built into the
  binaries. No autonomous upload, activation request, or BT auth JSON was
  observed. The unit was already licensed, and the upload is browser-driven.
- **Not demonstrated:** phone compromise, audio interception, vendor retention,
  or re-identification of a specific person from the published evidence.

## Mitigations

- Minimize what the device logs: never log the AP passphrase, link keys, or full
  phone identifiers.
- Redact the log bundle before storage and before upload; make redaction the
  default, not an option.
- Store pairing secrets in a secure element or TEE, or encrypt them with a
  device-bound key.
- Give each unit a unique AP passphrase and a unique pairing identity.
- Disclose retention and upload behavior in the product documentation; obtain
  consent before uploading logs.
- Provide a factory reset that securely erases keys and logs, and document
  whether residual data can be recovered.

## Limits

LINDDUN does not establish legal compliance. The assessment did not review the
vendor's privacy policy, data-processing agreements, retention schedule, or
jurisdiction. The matrix describes technical data flows, not a legal opinion.
