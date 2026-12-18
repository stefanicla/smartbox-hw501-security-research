# CVSS v4.0 scoring

Scores use CVSS v4.0 (FIRST, 2023-11-01) and the `cvss` Python library version
3.6. The library computed the scores from the vectors; the numbers were not
hand-copied. Vectors and scores are stored in `data/findings.csv`.

## Scoring policy

- **Base + Threat metrics only.** Environmental metrics are not used because the
  publication does not assume a particular deployment. Threat metrics are left
  at `E:U` (Unreported) or `E:X` (Not Defined); internal testing is not treated as
  evidence of active exploitation.
- **Attack Vector.** `AV:A` for attacks from the device's access point,
  `AV:P` for physical/root access, and `AV:L` for a local shell. No finding is
  scored `AV:N`, because the confirmed services are on the local AP and no
  Internet exposure was found.
- **Subsequent systems.** `SC:N`, `SI:N`, `SA:N` unless impact on the phone or
  vehicle was demonstrated. It was not. This is the main reason the anchor
  finding scores `High` rather than `Critical` even though it gives root on the
  adapter.
- **Qualitative severity is separate.** The finding headers use `Critical`,
  `High`, `Medium`, and `Low` for the consequence on the adapter. Those words are
  a judgement; the CVSS score is the standardized number. Both are shown.

## Scored findings

| Finding | Vector | Score | CVSS severity | Why |
|---|---|---|---|---|
| `SBX-2026-01` | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 8.7 | High | AP-adjacent, no authentication, full confidentiality/integrity/availability impact on the adapter. No demonstrated impact on the phone or vehicle. |
| `SBX-2026-02` | `CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 7.7 | High | The update path is unauthenticated and accepts an unsigned image. `AT:P` reflects the crafted package and handler state; if those are considered fully attacker-controlled, `AT:N` yields 8.7. The conservative value is used. The final flash was not executed. |
| `SBX-2026-03` | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:L/SC:N/SI:N/SA:N` | 8.7 | High | No authentication, read/write settings and logs, limited availability impact (reset/DoS not demonstrated). |
| `SBX-2026-04` | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 7.1 | High | A default credential alone. The score is intentionally modest because the credential is a precondition for other findings, not an end effect. |
| `SBX-2026-05` | `CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` | 7.0 | High | Scored as a physical/USB exposure. ADB was not reachable in the tested configuration, so the score is conditional and should not be used to prioritize the finding. |
| `SBX-2026-06` | `CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N` | 6.8 | Medium | Physical/root access is required to read or replace the keys. The loss of AirPlay/BT identity is high impact, but impersonation was not demonstrated and availability is unaffected. |
| `SBX-2026-09` | `CVSS:4.0/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N` | 7.1 | High | The log bundle is readable from the AP and exposes credentials and identifiers. CVSS captures confidentiality only; the privacy harm is discussed in the privacy assessment. |

## Not scored

| Finding | Reason |
|---|---|
| `SBX-2026-07` | Missing verified boot is a defense-in-depth weakness. A score would depend on an assumed physical or root path and a persistence test that was not performed. |
| `SBX-2026-08` | Kernel hardening gaps have no standalone exploit. Scoring the configuration would imply an attack that was not demonstrated. |
| `SBX-2026-10` | Version-in-range CVEs are not proof of reachability or exploitability. No CVE was exploited. |
| `SBX-2026-11` | The keys are confirmed, but the network send and the PIN default are not. A score would overstate the validated path. |
| `SBX-2026-12` | TXT values were not observed. The disclosure is a capability, not a confirmed leak. |

## Reading the scores

A CVSS score is not a usage recommendation. `SBX-2026-01` is 8.7 because CVSS
does not credit an unproven phone or vehicle compromise. In practice, the
adapter sits in the audio path and holds long-lived pairing identities, so its
compromise matters more than the number alone suggests. Conversely,
`SBX-2026-05` is 7.0 but was a negative result at runtime; it should not be
described as an active remote-access service on the unit as tested.

## Reproduce

```sh
python3 - <<'PY'
import csv, cvss
for row in csv.DictReader(open('data/findings.csv', encoding='utf-8')):
    if row['cvss_vector']:
        c = cvss.CVSS4(row['cvss_vector'])
        print(row['public_id'], c.base_score, c.severities()[0])
PY
```

The `cvss` library must be installed in an isolated environment. The score is a
property of the vector; if a vector changes, recompute it and update the CSV and
this table together.
