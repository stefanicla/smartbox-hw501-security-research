# AI-assisted research — SmartBox HW501

This assessment was performed with a large language model (LLM) acting as an analysis and drafting assistant under human supervision. This document records the exact provenance, the division of labour, how AI-generated hypotheses were tested and corrected, and the limits of the approach. It is intended to let a reader judge which parts of the work are tool-derived, which are model interpretation, and which were experimentally confirmed.

## 1. Provenance

| Item | Value |
|---|---|
| Underlying model | `deepseek-v4.1-flash` (DeepSeek V4.1 Flash) |
| Agent harness / interface | Claude Code CLI 2.1.337 |
| Reverse-engineering platform | REA MCP 6.9.0 |
| Disassembler/decompiler | Ghidra 12.2 PUBLIC |
| Supporting tools | capstone 5.0.x, pyelftools 0.33, lief, unblob, lz4, tcpdump |
| Subagents used | `Explore` and `general-purpose` |
| REA concurrency | Serialized on the main thread; the MCP server binds one active binary |
| Human-in-the-loop | 19 `AskUserQuestion` events; permission decisions included dynamic-test authorization and cleanup |
| Researcher role | Project owner, device operator, and supervisor |
| Model role | Proposed hypotheses and drafted analysis, text, and test plans |
| Human role | Authorized tests, operated the controlled lab, reviewed claims, owns the publication decision |
| Execution location | Analysis tools ran locally; model inference was remote |

### 1.1 Attribution correction

An earlier accessible PDF credited "Analista: Claude Code". That names the agent harness, not the underlying model. The correct attribution is:

- **Harness:** Claude Code CLI 2.1.337.
- **Model:** `deepseek-v4.1-flash` (DeepSeek V4.1 Flash).

"Claude Code" should not be read as the model name in this project. The harness is the interface that issued tool calls and captured output; the model produced the analysis and text.

### 1.2 What the approval count means

The 19 `AskUserQuestion` events are approval checkpoints, not autonomous model decisions. The recorded permission decisions include dynamic-test authorization and cleanup. Each event was a decision point for the human. A recorded approval is not evidence that the model independently performed the action.

## 2. Division of labour

| Activity | LLM and harness | Human supervisor |
|---|---|---|
| Define scope and rules of engagement | Drafted options and wording | Set and approved scope; owned legal/ethical responsibility |
| Acquire OTA firmware | Proposed acquisition steps and integrity checks | Authorized and supervised the acquisition and controlled the environment |
| Extract and inventory artifacts | Issued local tool calls; summarized listings and hashes | Reviewed results and evidence placement |
| Static analysis | Directed searches for strings, cross-references, handlers, and sinks; drafted interpretations | Reviewed claims against evidence; decided what was strong enough to publish |
| Reverse engineering | Requested decompilation and call-path analysis through REA/Ghidra; summarized pseudocode | Reviewed conclusions; authorized deeper analysis where needed |
| Kernel analysis | Directed parsing of the boot image, LZ4 decompression, and IKCONFIG extraction; summarized the config | Reviewed the method and accepted or rejected claims |
| Dynamic test design | Proposed bounded, benign tests and cleanup steps | Authorized, operated, or directly supervised every dynamic test |
| Dynamic test execution | Did not execute or independently validate experiments | Authorized and supervised the isolated AP, probes, dumps, captures, and reboot; confirmed cleanup |
| Evidence review | Cross-checked notes, ledger statuses, and artifacts | Reviewed evidence and contradictions, reviewed public wording |
| Framework mapping | Drafted CWE/CVSS/EMB3D/ISTG/LINDDUN mappings | Reviewed and accepted them as analytical, not certification |
| Publication | Drafted the public documents | Reviewed claims and redactions; owns the publication decision |

The model's tools operated on local files and local binaries. That does not make the model a local component: inference was remote, and the model saw selected tool output. See [§8](#8-local-tools-and-remote-inference).

## 3. How static findings were investigated and validated

Static findings were not accepted because a model said they were true. Each one followed a chain:

1. **Identify the artifact.** Record the path, size, and SHA-256. Confirm it is the artifact being discussed.
2. **Locate the mechanism.** Find the handler table entry, format string, configuration line, import, or call site.
3. **Trace the data flow.** Decompile the containing function and follow request fields or configuration values to a sink such as `system`, `popen`, `tar`, `dd`, `strcpy`, or `memcpy`.
4. **Cross-check independent evidence.** Compare the binary logic with strings, scripts, configuration, runtime logs, or a second binary.
5. **Assign a provisional status.** Use confirmed static, inferred, negative, or unknown. Record the evidence anchor and confidence.
6. **Test only if safe and authorized.** If a benign dynamic test can settle the question, the human authorizes it. The test uses a marker or read-only operation and has a cleanup plan.
7. **Update or downgrade.** A negative test can narrow a claim. An untested final step stays "statically supported", not "confirmed live".

Examples:

| Finding | Static work | Validation | Final status |
|---|---|---|---|
| `getlogs` command injection | Format string built from client fields; `system()` import; tar command in `UpdateServer` | Benign `$()` marker; HTTP 200; marker retrieved; `/proc/self/status` showed Uid/Gid 0; cleanup verified | Dynamically confirmed |
| Unauthenticated firmware update | Chunk upload, `tar -xvf`, self-supplied MD5, `dd` to app partition | Final flash not executed; no verified recovery path had been demonstrated | Statically confirmed; final flash not executed |
| Root ADB daemon | `ADB_AUTH_ENABLE` flag in `.sbss`, zero-initialized; root adbd; `/bin/adb_shell` to `/bin/sh` | USB gadget did not enumerate in 60 s; `adb devices` empty; port 5037 closed; runtime env fetch 404 | Root daemon confirmed; host access not established |
| AirPlay identity | Parsed binary plist; `kSecValueData` is public key plus private seed | Mathematical check: the private seed derives the stored public key | Keypair confirmed; impersonation inferred |
| Bluetooth link key | Parsed `ZABT` TLV cache; compared 16-byte values with `bt.log` | One value matched three log occurrences | One real link key confirmed; abuse inferred |
| Kernel hardening | Decompressed LZ4 kernel; extracted IKCONFIG; read config symbols | Static only; kernel not executed | Confirmed static |
| CVE applicability | Version strings and build paths; affected ranges; reachability argument | No exploit attempted | Version-in-range; exploitability unknown |

The distinction between "the code does X" and "X was observed" is kept throughout. A decompiled `system()` call proves a sink exists; it does not prove that a particular request reaches it. A version string proves a version; it does not prove a CVE is exploitable on this build.

## 4. How AI-generated hypotheses were evaluated

Hypotheses were treated as provisional until an evidence anchor supported them. The working questions were:

- **What exactly is claimed?** A version, a code path, a configuration, an observed behaviour, or an impact?
- **What would falsify it?** Is there a safe observation that would show the claim is wrong?
- **Is the evidence independent?** Do two artifacts agree, or is the model reading the same string twice?
- **Is the step from code to impact demonstrated?** If not, the impact is labelled inferred.
- **Is the scope correct?** Does the evidence belong to HW501, this firmware build, and this configuration?

Practical rules:

- **Separate version from vulnerability from exploit.** "Component X is version Y" and "CVE Z affects version Y" do not establish "the device is exploitable".
- **Do not turn absence into proof.** An empty string scan or an empty indicator file is not evidence that a feature is absent.
- **Prefer the weaker claim.** If a private key is confirmed but abuse is not, publish the exposure and mark impersonation as inferred.
- **Record what would close the gap.** Each limitation names the test or artifact that would settle it.
- **Keep the evidence anchor.** A claim without an artifact, hash, configuration line, or runtime observation was not promoted to a finding.

The findings ledger used status labels (`C` confirmed, `I` inferred, `U` unknown) and a severity separate from practical risk. The public [`../data/findings.csv`](../data/findings.csv) keeps the same separation: validation status, confidence, technical severity, and practical risk are distinct columns.

## 5. How stale claims, false positives, and overstatements were caught

Three mechanisms did most of the work:

1. **A fact-sheet cross-check.** The report and notes were reduced to source-referenced facts and compared line by line with the evidence. This caught claims that had been true earlier but were invalidated by later work, and claims that had drifted from "possible" to "confirmed".
2. **Ledger status review.** Each finding had to keep a status consistent with its evidence. A claim marked "confirmed" without a runtime observation was downgraded; a claim marked "unknown" with a matching artifact was promoted.
3. **Dynamic confirmation and manual review.** Where a benign test existed, it was run. Where it did not, the wording was weakened. The human reviewed the final text and rejected claims that outran the evidence.

Representative corrections (the full 35-row ledger is in [Corrections](corrections.md)):

| Earlier implication | Correction | How it was caught |
|---|---|---|
| The RCE is remote over the Internet | The confirmed path is local to the AP; the attacker must join with the product-wide default PSK | Network listeners were on the AP interface; no port-forward or Internet-facing service was found |
| The phone is compromised | No phone compromise was demonstrated; stored phone data and key material are on the dongle | Evidence was on the device; impersonation was inferred, not observed |
| Telemetry was observed | No autonomous external traffic in two windows; activation was not exercised | Packet captures showed only local and synthetic traffic |
| The firmware was flashed | Firmware replacement is static logic; the flash step was not executed | Dynamic work used benign markers and read-only dumps |
| ADB root shell is accessible | Root adbd is present, but USB did not enumerate and 5037 was closed | Negative USB and network tests; runtime env fetch 404 |
| The serial console gives root | `inittab` configures it, but `console=` is empty and UART was not tested | Runtime cmdline and kernel log |
| `private.bin` is encrypted | Encryption is unconfirmed; the structure is 32 high-entropy bytes plus `0xFF` | No header, IV, tag, or strings; no decryption attempted |
| The kernel was not fully decompressed | It was fully decompressed and IKCONFIG was extracted | Later kernel analysis superseded the stale clause |
| OpenSSL 1.1.1 is present | OpenSSL is absent from app and rootfs | Rootfs was recovered; no `libssl`/`libcrypto` dependency or string |
| The rootfs is dated 2025-09-09 | The vendor build is 2025-08-29; 2025-09-09 is the kernel build and forced clock | `openwrt_release` build ID versus kernel string |
| There are 37 IPv4 addresses | There are 37 occurrences of one address | Re-count of the log |
| No SUID because modes were lost | A mode-preserving listing shows no SUID/SGID in 265 rootfs and 43 app entries | Listing review; the 0644 caveat applies only to extracted copies |
| The root password was cracked | It was not cracked; the console path does not use it | Hash type and wordlist result |
| mDNS leaks the serial number | The TXT keys exist, but values were never observed | Static strings only; no mDNS values captured |

The pattern is consistent: the model is good at generating a plausible mechanism, and the review process is what decides whether the mechanism was observed, inferred, or contradicted.

## 6. Human-in-the-loop workflow

```mermaid
flowchart TD
  A["Human: define question, scope, and authorization"] --> B["LLM: propose analysis plan and hypotheses"]
  B --> C["Claude Code CLI: issue local tool calls"]
  C --> D["Local tools: REA/Ghidra, readelf, strings, scripts, tcpdump"]
  D --> E["LLM: interpret output, draft analysis and provisional status"]
  E --> F{"Human review: is the evidence sufficient?"}
  F -- "No" --> B
  F -- "Static evidence only" --> G["Record as confirmed static, inferred, or unknown"]
  F -- "Needs an experiment" --> H["Human: approve and bound an isolated test"]
  H --> I["Human-operated test with benign payload"]
  I --> J["Evidence package with hashes"]
  J --> K["Human review of the result"]
  K --> L["Human: confirm, downgrade, or withdraw the claim"]
  G --> L
  L --> M["Publish with status labels and evidence anchors"]

  classDef human fill:#e8f1fb,stroke:#2f5d8a,color:#102a43
  classDef llm fill:#f3ecff,stroke:#6b4fa0,color:#2d1b4e
  classDef cli fill:#fff4e5,stroke:#9a6b1f,color:#3d2a08
  classDef tool fill:#eef7ee,stroke:#3f7a3f,color:#173d17
  class A,H,I,K,L,M human
  class B,E llm
  class C cli
  class D,J tool
```

The model appears in proposal and interpretation/drafting nodes. It does not appear in the test-execution node or in the final decision node. The human authorizes and operates the experiment, and the human reviews the result before a claim is published.

## 7. Limitations of LLM-assisted reverse engineering

- **Decompiler output is partial.** The targets are stripped RISC-V binaries with Andes custom instructions. Some functions are reconstructed incompletely, and GP-relative references can defeat naive cross-reference scans. The model can mistake a partial view for the whole function.
- **The model can produce plausible mechanisms without proof.** A decompiled sink and a request field can suggest an injection, but reachability and sanitization must be demonstrated separately.
- **Absence is hard.** String scans, empty indicator files, and missing symbols do not prove that a feature is absent. The model is prone to treating "not found" as "not present"; the review process explicitly blocks that.
- **Context and staleness.** Early notes can be superseded by later dumps or analyses. A model reading an old note may repeat a stale claim. Cross-checking against the newest artifact and the ledger is required.
- **Vendor forks and backports.** Version strings do not encode patch level. The model can overstate CVE applicability when a vendor fork has backported a fix, or understate it when a fix is absent.
- **No experimental authority.** The model did not run the device, could not observe physical behaviour, and did not validate exploits. Any claim that requires an experiment was either tested by the human or left as inferred/untested.
- **Remote inference.** The model was not a local component. Selected prompts and tool output left the analysis host. This is disclosed below.
- **Confidence is a judgement.** The High/Medium/Low labels are structured judgements, not statistical probabilities. They should be read with the evidence anchor, not instead of it.

## 8. Local tools and remote inference

The analysis tools ran locally: extraction, string scans, `readelf`, decompilation through the local REA/Ghidra installation, kernel decompression, hashing, and packet capture. Firmware images and extracted binaries were not uploaded to a third-party malware or file-analysis service.

Model inference was remote. The model received prompts and selected tool output as part of the agent loop. Therefore:

- Do not claim that all research data remained local.
- Do not describe the analysis host as air-gapped from the model service.
- Do not claim that no data left the host; the correct statement is that analysis artifacts were processed locally and model inference was remote.
- Sensitive values were kept out of these documents. They do not reproduce raw logs, key material, or packet captures.

If a reader requires a fully local workflow, the static analysis can be repeated with local tools and a local model. This assessment does not claim that configuration.

## 9. Audit instructions for readers

A reader can check the work without trusting the model or the prose:

1. **Check the provenance.** Confirm the model, harness, and tool versions in [§1](#1-provenance). An attribution that says only "Claude Code" is incomplete: it names the harness, not the model.
2. **Check the hashes.** Compare the artifact hashes in [Methodology §9](methodology.md#9-reproduction-and-tool-versions) with the evidence manifests where available. Live dumps should match the originals byte for byte.
3. **Read the status label first.** "Confirmed live", "confirmed static", "inferred", "negative", and "not tested" are different claims. Do not promote an inferred impact to a confirmed one.
4. **Trace dynamic claims to a package.** A runtime claim should identify the payload, the response, the output file, and the cleanup. If the package is missing, the claim should say so.
5. **Re-run the static checks.** The scripts for indicator extraction, string cross-references, kernel decompression, and traffic capture are retained in the private audit workspace. Hash the input first.
6. **Treat empty files as gaps.** An empty output, a 404, or a missing probe is not a negative finding unless the test was designed and scoped as one.
7. **Respect the redactions.** Raw logs, keychain/TLV files, `private.bin`, password hashes, and packet captures contain secrets or personal data. They are not reproduced here.
8. **Check the date of the vulnerability data.** CVE applicability was assessed on 2026-11-28. New advisories or vendor patches can change it.
9. **Do not read framework mappings as certification.** CWE, CVSS, EMB3D, ISTG, and LINDDUN mappings organize the findings; they do not certify compliance or completeness.
10. **Report discrepancies.** If a public statement does not match its evidence anchor, treat the anchor as authoritative and raise the discrepancy. The ledger in [Corrections](corrections.md) is the record of previous wording changes; it is not a guarantee that no error remains.

## 10. Bottom line

The LLM accelerated technical synthesis, decompiled-code reading, hypothesis generation, and drafting. It did not provide experimental validation, did not authorize tests, and did not decide publication. The human owned the device, authorized and supervised the isolated experiments, reviewed the evidence, and corrected the model's overstatements. The public claims are therefore a mixture of tool-derived facts, model interpretation, and human-reviewed judgement, labelled accordingly.
