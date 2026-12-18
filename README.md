# Security Assessment and Reverse Engineering of the SmartBox HW501 Wireless CarPlay / Android Auto Adapter

An independent, evidence-based security assessment of a white-label wireless
CarPlay / Android Auto adapter. The study combines firmware analysis, reverse
engineering, and a small set of authorized, non-destructive live tests on one
unit. It documents what was confirmed, what was inferred, and what remains
untested.

**Start here:** [Accessible security assessment (PDF)](reports/security-assessment.pdf) ·
[Technical report](reports/technical-report.md) ·
[Findings](findings/README.md) ·
[Framework mappings](mappings/README.md)

> **Scope note.** The confirmed command execution is reachable from the
> adapter's local Wi-Fi access point, not from the internet. No phone or vehicle
> compromise was demonstrated. The final firmware flash was not executed, and
> ADB was not reached in the tested configuration.

## At a glance

| Field | Value |
|---|---|
| Device | SmartBox HW501 wireless CarPlay / Android Auto adapter |
| Marketed AP name | `smartBox-32B0` |
| SoC | Allwinner V821, RISC-V 32-bit (RV32) |
| Operating system | Linux 5.4.220; OpenWrt 21.02-SNAPSHOT / Tina 5.0 rootfs |
| Application firmware | OTA v126, version `20250630126`, SquashFS 4.0 XZ |
| Bluetooth | App `20240910`; stack `ZA_NAS_BT01 V2.7.2 20250611` |
| Flash | 16 MiB SPI NOR, nine MTD partitions |
| Assessment date | 2026-11-28; validation pass 2026-12-06 |
| Publication status | Published on GitHub; no vendor contact |

The adapter is a small Linux computer between the phone and the car's
infotainment unit. It exposes a Wi-Fi access point, a local web UI and HTTP API,
Bluetooth, USB, a firmware update path, and writable storage for pairing data.
That combination is the subject of the assessment.

## Device identification

![SmartBox HW501 adapter, front view](assets/images/device-front.jpg)

*The tested adapter: a black USB-A dongle with no visible model marking on this
face. Additional photographs: [retail packaging](assets/images/retail-packaging.jpg)
and [packaging label](assets/images/packaging-label.jpg). See
[`assets/images/README.md`](assets/images/README.md) for processing and redaction
notes.*

The unit identifies itself as `smartBox-32B0` and reports hardware model `HW501`.
The firmware contains a vendor build identifier and a public OTA service. The
product is white-label. The retail packaging as received carries a generic
product description and a manufacturer name, but it does not name `HW501` and
was not verified against the firmware build; the manufacturer's legal identity
is therefore not established in this publication.

## How the device works

The phone connects wirelessly; the adapter bridges CarPlay or Android Auto to
the car's head unit over USB. A local access point provides the web UI and the
HTTP API used for setup, status, logs, and updates. The adapter also stores
long-lived pairing identities: an AirPlay pairing identity and Bluetooth link
keys for paired phones.

```mermaid
flowchart LR
  Phone["Smartphone<br/>CarPlay / Android Auto"] <-->|"Wi-Fi + Bluetooth"| Adapter["SmartBox HW501"]
  Adapter <-->|"USB"| Head["Vehicle head unit"]
  Adapter ---|"Local AP<br/>HTTP :80, mDNS"| Admin["Web UI / API"]
  Adapter -.->|"Plain HTTP"| Vendor["Vendor infrastructure"]
  Attacker["Nearby Wi-Fi attacker"] -.->|"Default AP passphrase"| Adapter
```

Solid lines are observed or directly evidenced; dotted lines are inferred or
static-only. The attacker path requires proximity and the product-wide default
passphrase. See [`docs/architecture.md`](docs/architecture.md) for the full
diagram and trust boundaries.

## Research scope and methodology

The assessment covered the application partition, the base root filesystem, the
kernel, U-Boot, UDISK, the local API, the update flow, Bluetooth/mDNS, external
endpoints, persistence surfaces, and platform hardening. It used:

- OTA acquisition and hash verification (118 chunks; MD5 match).
- SquashFS extraction, ELF analysis, string and cross-reference analysis.
- REA and Ghidra for decompilation, with a serialized REA workflow.
- Authorized live checks on an isolated AP: a benign `getlogs` marker, read-only
  dumps, passive traffic capture, and a reboot test.
- Framework mapping to CWE 5.0, CVSS v4.0, EMB3D 2.0.2, OWASP ISTG, and LINDDUN.
- A short validation pass on 2026-12-06 re-checked the API, runtime processes,
  USB/ADB state, boot configuration, and mDNS; its results are E-023–E-027.

The full method, tool versions, and confidence definitions are in
[`docs/methodology.md`](docs/methodology.md). The detailed evidence is indexed in
[`evidence/evidence-index.csv`](evidence/evidence-index.csv).

## AI-assisted research methodology

The assessment used an AI-assisted workflow, documented transparently:

| Component | Role |
|---|---|
| `deepseek-v4.1-flash` (DeepSeek V4.1 Flash) | Underlying language model |
| Claude Code CLI 2.1.337 | Agent interface and tool orchestration |
| REA MCP 6.9.0, Ghidra 12.2 PUBLIC | Reverse-engineering instruments |
| Researcher | Project owner, operator, and supervisor |

The model helped triage strings and cross-references, draft analysis, and check
consistency. The researcher set the scope, authorized dynamic tests, reviewed
the evidence, and is responsible for the conclusions. Analysis tools ran
locally; model inference is remote, so this publication does not claim that all
research data remained on the local host. The model does not perform
experimental validation. See
[`docs/ai-assisted-research.md`](docs/ai-assisted-research.md) for the detailed
division of labor, the human approval points, and the limits of LLM-assisted
reverse engineering.

## Key findings

The private ledger had 42 entries; many shared a root cause or were supporting
evidence. They are consolidated into twelve public findings. The qualitative
severity describes the consequence on the adapter; CVSS v4.0 is shown separately
and is deliberately conservative.

| ID | Finding | Severity | CVSS | Validation |
|---|---|---|---|---|
| [SBX-2026-01](findings/SBX-2026-01-getlogs-command-injection.md) | Unauthenticated root command injection via `/getlogs` | Critical | 8.7 High | Dynamically confirmed |
| [SBX-2026-02](findings/SBX-2026-02-unsigned-firmware-update.md) | Unauthenticated firmware replacement without signature verification | Critical | 7.7 High | Static; final flash not executed |
| [SBX-2026-03](findings/SBX-2026-03-unauthenticated-api.md) | Unauthenticated local API; permissive CORS; no CSRF | High | 8.7 High | Dynamically confirmed |
| [SBX-2026-04](findings/SBX-2026-04-default-wifi-psk.md) | Shared default WPA2 passphrase removes the only access barrier | High | 7.1 High | Dynamically and statically confirmed |
| [SBX-2026-05](findings/SBX-2026-05-root-adb.md) | Root ADB daemon, authentication off by default; access not established | High static / negative runtime | 7.0 High | Static; runtime negative |
| [SBX-2026-06](findings/SBX-2026-06-pairing-secrets-cleartext.md) | AirPlay and Bluetooth pairing secrets in clear on writable UDISK | High | 6.8 Medium | Key material confirmed; abuse inferred |
| [SBX-2026-07](findings/SBX-2026-07-unverified-boot.md) | No verified boot; unsigned modules from a writable overlay | High/Medium | Not scored | Static; persistence untested |
| [SBX-2026-08](findings/SBX-2026-08-unhardened-kernel.md) | Unhardened kernel and exposed introspection interfaces | Medium/High | Not scored | Statically confirmed |
| [SBX-2026-09](findings/SBX-2026-09-log-bundle-exposure.md) | Log bundle exposes passphrase, network identifiers, and phone data | Medium technical / High privacy | 7.1 High | Dynamically and statically confirmed |
| [SBX-2026-10](findings/SBX-2026-10-outdated-components.md) | Outdated components with version-in-range CVEs | Medium | Not scored | Static support; not validated |
| [SBX-2026-11](findings/SBX-2026-11-hardcoded-keys.md) | Hardcoded Bluetooth/licensing AES keys and predictable PIN | Medium | Not scored | Keys static; PIN inferred |
| [SBX-2026-12](findings/SBX-2026-12-mdns-disclosure.md) | mDNS advertises services and identifying TXT keys | Low | Not scored | Static inference; values not observed |

![Findings by severity](assets/charts/severity-distribution.svg)

![Findings by validation status](assets/charts/validation-status.svg)

The charts are generated from [`data/findings.csv`](data/findings.csv); they are
not illustrative. Negative results and unresolved hypotheses are listed in
[`findings/negative-results.md`](findings/negative-results.md).

## What this means in practice

- **On an exposed network, the adapter is not a trust boundary.** Anyone who
  joins its access point can reach the unauthenticated API. The confirmed
  command injection gives root on the adapter.
- **The update path is not authenticated.** The code accepts an unsigned image;
  the final write was not executed in testing. Treat updates as a persistence
  capability, not as a demonstrated compromise.
- **The adapter holds long-lived identities.** AirPlay and Bluetooth pairing
  secrets are stored in clear on a writable filesystem. If the adapter is
  compromised or physically accessed, those identities can be copied. Active
  impersonation was not demonstrated.
- **The phone and vehicle are downstream.** No phone or vehicle compromise,
  audio interception, or CAN access was demonstrated. A compromised adapter sits
  in the audio path, which is why the design weaknesses matter.
- **No intentional backdoor or autonomous telemetry was found in the examined
  windows.** The app partition had no telnet, SSH, or reverse shell. A 240-second
  idle capture and a reboot capture showed no autonomous external traffic. The
  unit was already licensed, so activation was not exercised. These are narrow
  negative results, not proof of safety.

## Privacy and external communications

The adapter collects and stores the AP passphrase, SSID/BSSID, chip ID, phone
Bluetooth name and address, AirPlay identity, and Bluetooth link keys. A
user-initiated log bundle contains the same data and is downloadable from the
access point. The UI can upload that bundle; no upload was observed. Static
endpoints include OTA, activation, and Bluetooth authentication, all over plain
HTTP. No autonomous external traffic was observed in the two capture windows.

Read [`docs/privacy-assessment.md`](docs/privacy-assessment.md) for the data
flows and the LINDDUN analysis, and
[`docs/network-analysis.md`](docs/network-analysis.md) for endpoints and
captures.

## Security framework mappings

| Framework | What it adds | Link |
|---|---|---|
| MITRE CWE 5.0 | Root-cause classification | [`mappings/mitre-cwe.md`](mappings/mitre-cwe.md) |
| CVSS v4.0 | Standardized, conservative severity | [`mappings/cvss-v4.md`](mappings/cvss-v4.md) |
| MITRE EMB3D 2.0.2 | Embedded-device properties, threats, mitigations | [`mappings/mitre-emb3d.md`](mappings/mitre-emb3d.md) |
| OWASP ISTG | Test coverage matrix | [`mappings/owasp-istg.md`](mappings/owasp-istg.md) |
| LINDDUN | Privacy threat categories | [`mappings/linddun.md`](mappings/linddun.md) |

The mappings are analytical aids, not certifications. The ISTG matrix is a
coverage statement for this assessment, not a device security score. No
framework identifier is invented; every ID is pinned in `mappings/data/`.

## Repository map

| Path | Contents |
|---|---|
| [`docs/`](docs/) | Device, architecture, firmware, network, privacy, threat model, methodology, AI, limitations, corrections, glossary |
| [`findings/`](findings/) | Twelve consolidated findings plus negative results |
| [`mappings/`](mappings/) | CWE, CVSS, EMB3D, ISTG, LINDDUN |
| [`evidence/`](evidence/) | Sanitized excerpts, hashes, and the evidence index |
| [`scripts/`](scripts/) | Public-safe reproducibility and quality checks |
| [`assets/`](assets/) | Diagrams, charts, and device photographs |
| [`reports/`](reports/) | Technical report, accessible PDF, and build sources |

## Reproduce and verify

```sh
python3 scripts/verify_hashes.py evidence/sanitized/hashes/firmware-sha256.txt
python3 scripts/check_framework_ids.py
python3 scripts/check_publication.py
scripts/sanitize_check.sh
```

The scripts are for an authorized laboratory. Read
[`scripts/README.md`](scripts/README.md) before running anything that touches a
device. The public evidence is sanitized; raw firmware, dumps, logs, pcaps, and
key material are withheld.

## Limitations

The main limits are stated plainly:

- The final firmware flash was not executed.
- ADB did not enumerate over USB and port 5037 was closed; the auth-off default
  is static, and the daemon was not running in the final power-adapter boot.
- Activation was not exercised because the unit was already licensed.
- Full SPI flash, fuse state, UART, FEL, fastboot, and recovery were not tested.
- Persistence, AirPlay/Bluetooth impersonation, and CVE exploitability were not
  demonstrated.
- The traffic captures are short windows on an isolated lab network.
- Photographs cover the adapter exterior, retail packaging, and packaging label;
  the rear label, port detail, and PCB were not photographed.
- Independent public reverse-engineering write-ups of the HW501 platform exist;
  this assessment is independent and does not claim platform novelty. See
  [`docs/limitations.md`](docs/limitations.md#8-related-public-research).

See [`docs/limitations.md`](docs/limitations.md) and
[`docs/corrections.md`](docs/corrections.md) for the full list, including the 35
corrections to the private working report.

## Responsible disclosure

As of 2026-12-19, no vendor contact, advisory submission, or CVE request has
been made. The researcher decided to publish as independent research without
prior vendor notification. The repository is published at
<https://github.com/stefanicla/smartbox-hw501-security-research>. Private
disclosure drafts, including full reproduction detail, are kept outside this
repository. See [`DISCLOSURE.md`](DISCLOSURE.md) for the verified timeline and
next actions.

## Attribution and license

**Researcher:** `stefanicla` (GitHub).
**Security contact:** GitHub Security Advisories for this repository; see
[`SECURITY.md`](SECURITY.md).
**AI assistance:** `deepseek-v4.1-flash` through Claude Code CLI 2.1.337, with
REA 6.9.0, Ghidra 12.2 PUBLIC, and other local tools. The researcher supervised
the work and is responsible for the conclusions.

Documentation, diagrams, charts, device photographs, and the accessible report
are licensed under CC BY 4.0; original scripts are licensed under MIT.
Third-party firmware, binaries, SDKs, and trademarks are not covered. See
[`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`LICENSE-MIT`](LICENSE-MIT).
