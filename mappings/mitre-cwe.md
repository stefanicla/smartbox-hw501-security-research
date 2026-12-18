# MITRE CWE mapping

CWE classifies the weakness that makes a finding possible, not the harm that
follows. The primary CWE is the root cause; secondary CWEs describe closely
related design or implementation failures. Names follow CWE 5.0.

## Summary

| Finding | Primary CWE | Secondary CWEs | Confidence |
|---|---|---|---|
| `SBX-2026-01` | CWE-78 Improper Neutralization of Special Elements used in an OS Command | CWE-306 Missing Authentication for Critical Functionality | Direct |
| `SBX-2026-02` | CWE-494 Download of Code Without Integrity Check | CWE-347 Improper Verification of Cryptographic Signature; CWE-354 Improper Validation of Integrity Check Value; CWE-319 Cleartext Transmission of Sensitive Information | Direct |
| `SBX-2026-03` | CWE-306 Missing Authentication for Critical Functionality | CWE-352 Cross-Site Request Forgery; CWE-942 Permissive Cross-domain Security Policy with Untrusted Domains | Direct |
| `SBX-2026-04` | CWE-1392 Use of Default Credentials | CWE-798 Use of Hard-coded Credentials; CWE-521 Weak Password Requirements | Direct |
| `SBX-2026-05` | CWE-306 Missing Authentication for Critical Functionality | CWE-287 Improper Authentication; CWE-1188 Initialization of a Resource with an Insecure Default | Direct for the static default; candidate for reachability |
| `SBX-2026-06` | CWE-312 Cleartext Storage of Sensitive Information | CWE-522 Insufficiently Protected Credentials; CWE-732 Incorrect Permission Assignment for Critical Resource; CWE-359 Exposure of Private Personal Information to an Unauthorized Actor | Direct for storage; candidate for abuse |
| `SBX-2026-07` | CWE-347 Improper Verification of Cryptographic Signature | CWE-494 Download of Code Without Integrity Check; CWE-693 Protection Mechanism Failure | Direct for the missing verification; candidate for persistence |
| `SBX-2026-08` | CWE-693 Protection Mechanism Failure | CWE-1188 Initialization of a Resource with an Insecure Default; CWE-200 Exposure of Sensitive Information to an Unauthorized Actor | Direct for the configuration |
| `SBX-2026-09` | CWE-532 Insertion of Sensitive Information into Log File | CWE-312 Cleartext Storage of Sensitive Information; CWE-200 Exposure of Sensitive Information to an Unauthorized Actor; CWE-359 Exposure of Private Personal Information to an Unauthorized Actor | Direct |
| `SBX-2026-10` | CWE-1104 Use of Unmaintained Third Party Components | CWE-1395 Dependency on Vulnerable Third-Party Component; CWE-693 Protection Mechanism Failure | Candidate; version-in-range only |
| `SBX-2026-11` | CWE-798 Use of Hard-coded Credentials | CWE-321 Use of Hard-coded Cryptographic Key; CWE-1392 Use of Default Credentials | Direct for the keys; candidate for the PIN |
| `SBX-2026-12` | CWE-200 Exposure of Sensitive Information to an Unauthorized Actor | CWE-359 Exposure of Private Personal Information to an Unauthorized Actor | Candidate; TXT values not observed |

## Why these choices

**`SBX-2026-01` — CWE-78, not CWE-306 alone.** The server does not authenticate
the request, but the decisive weakness is that a client-controlled value reaches
a shell command without neutralization. CWE-306 is retained because the missing
authentication is what makes the sink reachable from the AP.

**`SBX-2026-02` — CWE-494, with CWE-347 and CWE-354.** The update path accepts
an image without a cryptographic signature. It also compares an MD5 value that
travels in the same archive, which is an integrity-check weakness rather than a
signature check. CWE-319 records that the update channel is plain HTTP.

**`SBX-2026-03` — CWE-306, CWE-352, CWE-942.** The API has no authentication,
no session token, and no Origin check, and it returns
`Access-Control-Allow-Origin: *`. CWE-352 is used for the CSRF consequence;
CWE-942 for the permissive cross-origin policy.

**`SBX-2026-04` — CWE-1392.** The WPA2 passphrase is a product-wide default.
CWE-798 is secondary because the same value is embedded in the application, and
CWE-521 because the value is short and predictable. The finding does not claim
that every unit uses the same value; one unit was tested, and the string is
shared in the firmware.

**`SBX-2026-05` — CWE-306, CWE-287, CWE-1188.** `adbd` implements RSA host
authentication but leaves it disabled unless `ADB_AUTH_ENABLE` is exactly `1`.
The default is an insecure initialization. The runtime reachability of ADB was
not established, so the confidence is lower for the exploitation path than for
the configuration.

**`SBX-2026-06` — CWE-312, CWE-522, CWE-732, CWE-359.** The AirPlay pairing
identity and Bluetooth link keys are stored in clear on a writable filesystem.
CWE-732 records that the files are not protected by permissions or integrity;
CWE-359 records the privacy consequence for paired-phone identifiers. AirPlay
and Bluetooth are treated as one finding because the root cause is the same
storage weakness, even though the affected secrets and impersonation scenarios
differ.

**`SBX-2026-07` — CWE-347, CWE-494, CWE-693.** No verified boot was observed in
the U-Boot environment or eGON strings, and an unsigned module is loaded from a
writable overlay. CWE-347 is the missing signature verification; CWE-494 is the
unsigned code path; CWE-693 is the failed protection mechanism. The finding is
about missing verification, not about a demonstrated bootkit.

**`SBX-2026-08` — CWE-693, CWE-1188, CWE-200.** The kernel configuration omits
several exploit mitigations and exposes `/proc/config.gz`, dmesg, debugfs and
other introspection interfaces. CWE-200 is secondary because the configuration
and logs reveal implementation details. No standalone kernel exploit was
demonstrated.

**`SBX-2026-09` — CWE-532, CWE-312, CWE-200, CWE-359.** The log bundle is
created in a served directory and includes the AP passphrase, SSID/BSSID, chip
ID, phone name/MAC, and a Bluetooth link key. CWE-532 is the root cause; the
others describe storage, exposure, and privacy consequences.

**`SBX-2026-10` — CWE-1104, CWE-1395, CWE-693.** Several components are old
enough to fall within published CVE ranges, but reachability and vendor patch
levels were not established. CWE-1104 is the primary mapping; CWE-1395 is the
dependency consequence. No CVE was exploited, so the confidence is candidate.

**`SBX-2026-11` — CWE-798, CWE-321, CWE-1392.** Two AES-128 keys are hardcoded
and shared between components. The local PIN default is inferred, not confirmed
at runtime. CWE-321 is the cryptographic-key form of CWE-798; CWE-1392 covers
the predictable PIN.

**`SBX-2026-12` — CWE-200, CWE-359.** mDNS TXT keys such as `serial_number`,
`deviceID`, and `model` exist in the binary. The values were not observed, so
the finding is an exposure capability, not a confirmed leak.

## Not mapped

The negative results (`N-01`…`N-04`) and the unresolved hypotheses (`H-01`…`H-04`)
are not assigned CWEs. A negative result is not a weakness, and a hypothesis
does not yet have a defensible root cause. `SBX-2026-10` does not receive a
separate CWE for each component version; that would turn a component inventory
into a list of duplicate weaknesses.
