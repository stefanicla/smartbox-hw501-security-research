# Negative results and unresolved hypotheses — SmartBox HW501

## Document metadata

| Field | Value |
|---|---|
| Document | Negative results and unresolved hypotheses |
| Scope | Tests that looked for a behaviour and did not find it, plus hypotheses that remain unproven |
| Device | SmartBox HW501 wireless CarPlay/Android Auto adapter |
| Firmware | App OTA v126 (`20250630126`); rootfs vendor build `tina.masnuo.20250829.041049`; Linux 5.4.220 |
| Evidence date | 2026-11-28 |
| Status | Narrow negative results; not proof of absence |
| Related findings | `SBX-2026-01` … `SBX-2026-12`; legacy `F*` and `E*` identifiers preserved below |

## Why this document exists

A security report is easier to overstate than to understate. This document
records the tests that looked for a behaviour and did not find it, and the
hypotheses that the evidence did not settle. Its purpose is to bound the claims
in the main findings, not to argue that the device is safe.

A negative result is evidence about a specific configuration and a specific
observation window. It is not a proof of absence in all configurations. For
example, "no autonomous external traffic in a 240-second idle capture" does not
mean the device never contacts the vendor; it means no such traffic was observed
in that window, on that already-licensed unit, with that network setup. The same
logic applies to the other entries.

These results are included because they:

- prevent a reader from inferring telemetry, a reverse shell, an ADB shell, or
  SUID privilege escalation that was not demonstrated;
- define what was and was not tested, so the findings are reproducible;
- identify the preconditions that a follow-up test would need.

## N-01 — No autonomous external traffic in the idle and reboot windows

**What was tested.** The adapter's AP-side traffic was captured while the host
provided Internet through NAT and the adapter had a default route through the
host. Two windows were recorded: a 240-second idle capture and a capture across
an authorised reboot. The host issued synthetic ICMP and DNS probes to validate
forwarding and resolution. The adapter's own traffic was identified by source
address `192.168.5.1`.

**Result.**

- Idle capture: 240 seconds, **109 packets**, 0 dropped. No autonomous external
  TCP, UDP, or HTTP traffic to the three known vendor endpoints
  (`43.138.184.52`, `124.222.149.224`, `49.234.37.233`) or to any other external
  host. Observed traffic was local HTTP to the adapter, ARP, the synthetic
  probes, and host-originated mDNS/ICMPv6.
- Reboot capture: **188 packets**, 0 dropped. No packet from `192.168.5.1` to an
  address outside `192.168.5.0/24`. The adapter emitted only DHCP replies and
  ARP. `/proc/uptime` after reconnection was 20.40 s, confirming the reboot. The
  last-boot log shows `check license status:1` at about 1.8 s, expected
  `netlink`/`bw_serial` errors, and `startBTConnect 2250`; it contains no
  activation, HTTP, or OTA line.
- The unit was already licensed (`check license status:1`). Activation and OTA
  on an unlicensed unit were **not tested**.

**Why it is narrow / what it does not prove.**

- The idle window was four minutes. A long-interval heartbeat, a daily check, a
  licence-expiry check, or first-boot activation would not necessarily appear.
- The unit was already activated and idle. A genuine activation test would need
  an unlicensed unit or licence removal, which was not performed.
- The adapter's default route was added about 16 seconds after reboot. Earlier
  attempts could not have reached the Internet, but the boot log shows no
  activation attempt, so the result is internally consistent.
- `wget` is absent, and `curl`/`nc` were not found in the standard paths. That
  limited the test's ability to generate an external HTTP request from the
  adapter; it is not evidence that the application cannot make one.
- The OTA download and the vendor log upload are browser-driven, not
  device-initiated. No update or upload was performed, so those paths were not
  observed either.
- **Absence in these windows is not proof of absence.** The correct statement
  is: no autonomous external traffic was observed in these two windows on this
  already-licensed unit.

**Legacy references.** F41, F42; E34, E35.

## N-02 — No telnet, SSH, or reverse shell found in the app partition

**What was tested.** The app partition was searched for telnet, SSH, dropbear,
reverse-shell, and `nc -e` strings and imports. The search covered the extracted
app binaries and the static IOC output.

**Result.** No telnetd, sshd, dropbear, reverse-shell listener, or `nc -e`
service was found in the app partition. `system()` and `popen()` are present and
are used for legitimate update, log, Wi-Fi, and Bluetooth operations.

**Why it is narrow / what it does not prove.**

- **Scope is the app partition, not the full flash.** The rootfs, kernel,
  bootloader, and UDISK were not exhaustively searched for a hidden shell.
- The empty IOC files (`susp.txt`, `shellapi.txt`) are inconclusive, not proof
  of absence. They record that the targeted pattern scan found nothing, not that
  no such functionality exists.
- The absence of a reverse-shell string does not mean the device cannot execute
  commands. `SBX-2026-01` is a confirmed unauthenticated root command injection
  through `/getlogs`; the legitimate shell use is the same mechanism.
- A hidden or dynamically constructed shell would not necessarily appear as a
  plain string.

**Legacy references.** F11; E11.

## N-03 — ADB not reachable in the tested configuration

**What was tested.** The runtime ADB state was checked through the confirmed
`getlogs` path, and USB and network access were attempted. The checks covered
the `adbd` process, the USB gadget IDs, the ADB key file, the USB enumeration,
`adb devices`, and the TCP listener list.

**Result.**

- `adbd` was running as root (PID 226 in the 2026-11-28 USB-configured boot),
  the FunctionFS endpoints were present, the gadget IDs were `0x18d1/0x4ee1`,
  and `/mnt/UDISK/adb_keys` was absent. In the 2026-12-06 power-adapter boot,
  `adbd` was not running, and the USB gadget sysfs and `/dev/usb-ffs/adb` were
  absent.
- The USB host did **not** enumerate `18d1:4ee1` within 60 seconds. `adb
  devices` was empty. The result was recorded as `no-authorized-device`.
- Port **5037** was not listening. The runtime listeners were 80, a dynamic
  `CPAAProxyEx` port (39801 in the initial audit; 34509 in validation), and the
  loopback mDNS control socket 5354.
- The runtime `ADB_AUTH_ENABLE` value was **not captured**: the
  `/proc/<adbd>/environ` fetch returned 404. Auth-off is a static conclusion
  from the binary, not a runtime observation.

**Why it is narrow / what it does not prove.**

- This is a negative result for the tested USB mode and network configuration.
  It does not prove that ADB can never be reached through another USB mode,
  gadget configuration, or boot state.
- The root `adbd` daemon and the static auth-off default remain a latent risk
  (`SBX-2026-05`). The correct statement is: root ADB daemon present when
  started; host access not established.
- The desktop `adb` client version and host USB stack were part of the test
  setup; a different host could behave differently.

**Legacy references.** F33, F35, F40; E27, E29, E32.

## N-04 — No SUID/SGID file found in the mode-preserving Squashfs listings

**What was tested.** The mode-preserving Squashfs listings were inspected for
SUID/SGID bits: 265 non-directory rootfs entries and 43 app entries.

**Result.** No SUID or SGID file was found in those listings.

**Why it is narrow / what it does not prove.**

- The result covers the listed entries, not the entire filesystem. Unlisted
  directories and files were not checked.
- Ownership and UID/GID values were not preserved in the extraction, so a file
  with an unexpected owner would not be identified by this check.
- File capabilities were not checked.
- The extracted on-disk copies are mode `0644`, but the Squashfs **listing**
  preserves modes. The `0644` caveat applies to the extracted copies, not to
  the listing.
- No on-device `find -perm -4000 -o -perm -2000` was run against the live
  filesystem. The conclusion is about the extracted image, not the running
  device in every state.
- For these reasons, "no SUID file found" is better supported than "the device
  has no SUID binaries," but the ownership and coverage gaps remain.

**Legacy references.** F32; rootfs listing evidence.

## H-01 — `private.bin` purpose is unknown

**Observation.** The `private` MTD partition is 65,536 bytes. The first 32 bytes
are high-entropy (29 distinct values, about 4.78 bits per byte); the remaining
65,504 bytes are `0xFF`. There is no string, magic value, IV, tag, length field,
or encryption metadata. The blob does not match the AirPlay key halves, the
Bluetooth TLV keys, the `SMER`/`SMIR` values, the `AUTHREQ` bodies, the phone
MACs, or the chip ID.

**Hypothesis.** The 32-byte value could be a raw key or seed (for example
AES-256, an Ed25519 seed, or an HMAC key), a SHA-256 digest, or a 32-byte
ciphertext. **Encryption is not confirmed.** The `0xFF` fill is characteristic
of an erased flash region with one provisioned value at offset 0.

**What would settle it.** Vendor/provisioning documentation, or a controlled
test that shows how the value is consumed. No decryption or brute force was
attempted. Treat the value as sensitive until its role is known.

**Legacy references.** F26; E22.

## H-02 — `blueware` `system()` / `chmod 777` PTY path may be injectable

**Observation.** `blueware` has a `system()` wrapper that formats into a
4096-byte stack buffer and calls `system()`. One confirmed format/argument pair
is `chmod 777 %s` with a PTY slave path. The helper is called from many sites.
Other format strings include `mkdir -p %s` and `killall` commands.

**Hypothesis.** A command injection is possible wherever a format argument is
attacker- or configuration-controlled. The PTY path itself is local, and no
externally reachable injection was proven. The `chmod 777` on PTY devices is a
local permission weakness regardless of injection.

**What would settle it.** A controlled test that traces every caller and shows
whether any path, name, or configuration value containing shell metacharacters
reaches the wrapper from an untrusted source. Until then, treat this as a
hardening finding, not a confirmed exploit.

**Legacy references.** F14.

## H-03 — Activation and OTA on an unlicensed unit were not tested

**Observation.** The test unit was already licensed (`check license status:1`).
The activation request builder and the OTA flow are present in the firmware, and
the OTA download is browser-driven. No activation request was observed at boot,
and no OTA update was performed.

**Hypothesis.** An unlicensed unit, or a unit whose licence is removed, may
contact the activation endpoint at boot or on first use. The OTA flow may
contact the update endpoint when a user starts an update. Neither behaviour was
observed because the preconditions were not met.

**What would settle it.** A test on an unlicensed unit, or an authorised licence
removal, with the same AP-side capture setup. That test was not authorised and
was not performed.

**Legacy references.** F6, F41, F42.

## H-04 — mDNS TXT values were not observed

**Observation.** `mdnsd`, `CPAAProxyEx`, `libAirPlay.so`, and `libCoreUtils.so`
contain service-type strings and TXT keys, including `serial_number`,
`deviceID`, `model`, `features`, `srcvers`, `protovers`, `manufacturer`,
`statusFlags`, and `name`. No mDNS packets originating from the adapter were
captured in the idle or reboot windows. The instance name, host name, and TXT
values were not observed.

**Hypothesis.** If the device populates the identifying TXT keys, a host on the
same link could learn the model, device identifier, versions, capabilities, and
possibly the serial number. The `serial_number` key and the SoC-serial-reading
code exist, but the path from the serial to the TXT record was not traced.

**What would settle it.** A controlled mDNS capture and DNS-SD enumeration of
the live device, recording the actual TXT values. Until then, the correct
statement is "may expose"; the evidence does not establish that a serial number
or any other specific identifier is advertised.

**Legacy references.** F13; E8.

## Why these negative results are narrow

The negative results share the same limits:

- **One device, one firmware.** The tests used a single HW501 unit with app OTA
  v126 and rootfs `20250829`. Other units, firmware versions, or build variants
  may differ.
- **Short observation windows.** The idle capture was 240 seconds; the reboot
  capture covered boot plus several minutes. Long-interval behaviour would not
  necessarily appear.
- **Preconditions not exercised.** The unit was already licensed and idle.
  First boot, licence expiry, user-initiated OTA, vendor log upload, physical
  UART, FEL/fastboot/recovery, Wi-Fi P2P mode, alternate USB modes, and a full
  flash read were not exercised.
- **Scoped searches.** The reverse-shell search covered the app partition, not
  the full flash. The SUID check covered the mode-preserving listings, not every
  file or the live filesystem. The ADB test covered one USB configuration and
  the network listener state.
- **Static conclusions where runtime capture failed.** ADB auth-off and the
  mDNS advertisement are static conclusions; the corresponding runtime values
  were not captured.

A negative result is therefore evidence about the tested configuration and
window, not a universal absence claim. It is still useful: it tells the reader
what was not found and what a follow-up test must change to be conclusive.

## What this document does not claim

This document does not claim that:

- the device never contacts the vendor, or that telemetry does not exist;
- the device has no reverse shell or hidden service anywhere in the flash;
- ADB is unreachable in every possible USB or boot configuration;
- the device has no SUID binaries, or that privilege escalation is impossible;
- `private.bin` is encrypted, or that it is a key;
- the `blueware` shell helper is exploitable;
- activation or OTA behaves the same on an unlicensed unit;
- mDNS exposes the serial number or any specific TXT value;
- the phone or the vehicle is compromised.

## References

- [`../docs/network-analysis.md`](../docs/network-analysis.md) — network
  listeners, HTTP surface, mDNS, and dynamic capture summaries.
- [`../data/findings.csv`](../data/findings.csv) — public finding records and
  legacy identifiers.
- [`../evidence/README.md`](../evidence/README.md) — publication classes and
  redaction policy.
- [`../mappings/mitre-cwe.md`](../mappings/mitre-cwe.md) — note that negative
  results and hypotheses are not assigned CWEs.
- [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md) — test coverage and
  status vocabulary.
- [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md) — why negative and
  unvalidated results are not scored.

## Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version. Records N-01 to N-04 and H-01 to H-04 with their scope limits. |
