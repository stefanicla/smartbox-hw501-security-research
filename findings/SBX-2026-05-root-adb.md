# SBX-2026-05 — Root ADB daemon with authentication disabled by default; access not established

| Field | Value |
|---|---|
| Public ID | `SBX-2026-05` |
| Title | Root ADB daemon with authentication disabled by default; access not established |
| Qualitative severity | High static / negative runtime |
| Practical risk | If ADB becomes reachable through another USB mode or configuration, it gives an unauthenticated root shell. It was not reachable in the tested configuration. |
| CVSS v4.0 | `CVSS:4.0/AV:P/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N` — **7.0 (High)**. The score is conditional on ADB being reachable; it was not reachable in the tested configuration. |
| Validation status | Statically confirmed; dynamic access not established |
| Confidence | Medium |
| Component | `adbd` |
| Affected version | rootfs `20250829` |
| First seen | 2026-11-28 |
| CWE | [CWE-306](https://cwe.mitre.org/data/definitions/306.html) (primary); [CWE-287](https://cwe.mitre.org/data/definitions/287.html), [CWE-1188](https://cwe.mitre.org/data/definitions/1188.html) (secondary) |
| EMB3D threats (TID) | TID-310, TID-224 |
| EMB3D properties (PID) | PID-22, PID-331, PID-33 |
| EMB3D mitigations (MID) | MID-018, MID-039, MID-057, MID-058 |
| OWASP ISTG tests | ISTG-PROC-AUTHZ-001, ISTG-PROC-AUTHZ-002, ISTG-DES-AUTHZ-001 |
| LINDDUN | None |
| Legacy references | F16, F33, F34, F35, F40 |
| Public report | `findings/SBX-2026-05-root-adb.md` |

## 1. Summary

The device ships an Android Debug Bridge daemon, `adbd`, and runs it as root. The daemon implements the Android RSA host-authentication handshake, but the handshake is gated by a single environment variable, `ADB_AUTH_ENABLE`. Only the exact string `"1"` enables it. The backing flag is zero-initialised, no script or application in the firmware sets the variable, and `/mnt/UDISK/adb_keys` (the trusted-host key file) is absent. With the flag unset, an incoming ADB `A_CNXN` packet is accepted without an `A_AUTH` challenge and the transport is marked authorised. The shell service then executes `/bin/adb_shell`, which runs `/bin/sh -c` with the daemon's credentials, uid 0.

Host access was not established on the tested unit. A USB host did not enumerate the expected `18d1:4ee1` gadget; the timed tests waited 60 seconds and `adb devices` was empty, and runtime `netstat` showed no listener on port 5037. The binary does statically install a smartsocket listener on `tcp:5037` on the root path, with an all-interfaces bind (`0.0.0.0`), but that listener was not present at runtime. The runtime value of `ADB_AUTH_ENABLE` was never captured: reading `/proc/<pid>/environ` through the available root command channel returned HTTP 404.

The accurate conclusion is: **root ADB daemon present when started; host access not established.** The confirmed root path on this unit was the `/getlogs` command injection (`SBX-2026-01`), not ADB.

## 2. Why this matters

A root ADB shell is full control of the adapter. It would allow reading the long-lived AirPlay and Bluetooth pairing secrets (`SBX-2026-06`), replacing files in the writable overlay or the bootloader environment (`SBX-2026-07`), installing unsigned kernel modules, and changing any application or network setting. It would also bypass every application-layer control, because the shell runs as uid 0 and does not depend on the web API.

That capability is conditional. Nothing in the runtime evidence shows a host reaching the daemon in the tested configuration. The finding matters because the default authentication policy is unsafe if the interface becomes reachable through a different USB mode, a different host controller, a configuration change, or a network path to the smartsocket. It does not establish that the phone, the vehicle, or any third party was accessed.

## 3. Technical root cause

### 3.1 The authentication switch

`adb_main()` starts at virtual address `0x13488`. It calls `getenv("ADB_AUTH_ENABLE")` and accepts only the exact two-byte string `"1"`:

- the first byte must be `0x31` (`'1'`);
- the second byte must be NUL.

Values such as `"10"`, `"true"`, and `"0"` leave the flag at zero. The flag is stored at `0x1f3d8` in `.sbss`, which is zero-initialised at load. When the variable is unset, the flag is never written and remains zero.

The literal `ADB_AUTH_ENABLE` appears only inside the `adbd` binary in the extracted firmware. No init script, profile, UDisk configuration file, or the main application `CPAAProxyEx` sets it.

### 3.2 The `A_CNXN` gate

`handle_packet()` starts at `0x12cb0`. The `A_CNXN` branch is at `0x12e84`:

- if the `ADB_AUTH_ENABLE` flag is zero, the handler writes `1` to the transport's authorised field at `t+0x48` and sends `A_CNXN` to the host. No token is generated, no signature is verified, and no key file is read.
- if the flag is one, the handler calls `send_auth_request()`, which reads 20 bytes from `/dev/urandom` and sends an `A_AUTH` token. The transport remains unauthorised until a valid 256-byte RSA signature arrives.

The authorised field is checked by service handlers. For example, the `A_OPEN` handler drops a request when `t+0x48` is zero, so an unauthorised transport cannot open `shell:`.

### 3.3 What authentication would require

When the flag is one, `auth_init()` initialises the trusted-key list, loads keys, and optionally creates an Android framework confirmation socket. The trusted-key path is `/mnt/UDISK/adb_keys`; an optional additional path can be supplied through `ADB_AUTH_EXTERNAL_KEY_PATH`.

`/mnt/UDISK/adb_keys` does not exist. In that state the key list is empty and every signature fails. There is no trust-on-first-use enrolment and no on-device approval prompt on this product: `confirm_key()` only forwards a host-supplied key to an optional framework socket, and does not add it to the trusted list or write the key file. The framework socket is not configured by the rootfs.

The practical policy is therefore:

| `ADB_AUTH_ENABLE` | `/mnt/UDISK/adb_keys` | Result |
|---|---|---|
| unset or not exactly `"1"` (firmware default) | absent | Accept any host that can reach the transport; no token and no prompt |
| `"1"` | absent | Deny all hosts; the empty key list cannot validate any signature |
| `"1"` | present and valid | Standard RSA challenge-response |

### 3.4 Root execution and the shell

In the 2026-11-28 USB-configured boot, `adbd` was observed as PID 226 with uid 0 through the Wi-Fi command-injection channel. The shell service opens a pseudo-terminal, forks, and executes:

```
execl("/bin/adb_shell", "/bin/adb_shell", arg1, arg2, NULL)
```

`/bin/adb_shell` is a small shell script. For `-c` it executes `exec /bin/sh -c "$2"`; otherwise it executes `/bin/sh`. There is no `setuid` or `setgid` in the child, so it inherits the daemon's root credentials.

The daemon contains the AOSP-style privilege-drop block, but its `property_get` and `property_set` implementations are two-instruction stubs that return zero without writing the caller's buffer. The privilege-drop decision therefore reads uninitialised stack values and cannot be predicted statically. Runtime evidence resolves it: the process is root.

### 3.5 USB gadget and startup

`/etc/setusbfunc.sh` has an `adb` branch that:

- creates the configfs gadget `g1` with the FunctionFS function `ffs.adb`;
- mounts FunctionFS at `/dev/usb-ffs/adb` with `uid=2000,gid=2000`;
- starts `adbd > /dev/null &` only when `/dev/usb-ffs/adb` does not already exist;
- defaults to USB IDs `0x18d1/0xd002` when no IDs are supplied.

`CPAAProxyEx` invokes `/etc/switch_android_normal.sh 0x18d1 0x4ee1 0`, which reaches `setusbfunc.sh adb 0x18d1 0x4ee1 0`. The runtime gadget IDs were `0x18d1/0x4ee1`, matching that string. The legacy `/etc/init.d/adbd` path is not active on this image because the legacy `android_usb` sysfs interface is absent and the custom `rcS` does not iterate `/etc/rc.d`.

### 3.6 The static smartsocket bind

On the root path, `adb_main` also installs a `*smartsocket*` listener for `tcp:5037`. The TCP bind helper zeroes the address field, producing `INADDR_ANY` (`0.0.0.0`), unlike the AOSP loopback bind for this listener. This is a static fact, not an observed exposure. The smartsocket accept path appears to proxy an `A_OPEN` request to a resolved transport rather than execute local services directly, and the exact reachability and authorisation of that path were not resolved. Runtime `netstat` showed no 5037 listener at all.

### 3.7 Authentication verifier caveat

The RSA verifier compares a fixed 236-byte PKCS#1 SHA-1 `DigestInfo` prefix followed by the raw 20-byte token. A stock Android host normally signs `SHA1(token)`. If the two conventions differ, enabling authentication with a provisioned key may fail to interoperate with a stock `adb` client. This is an inferred static observation. It does not affect the default, auth-disabled path, and it is not claimed as a vulnerability.

## 4. Preconditions and attack path

### 4.1 Preconditions

- Physical or logical access to the device's USB device port, or a network path to a listening smartsocket.
- The device must be in an ADB-capable USB mode. The normal application can switch the gadget to `18d1:4ee1`; the test host did not see that gadget enumerate.
- `ADB_AUTH_ENABLE` must be unset or set to a value other than exactly `"1"` at runtime. This is the static default; the runtime value was not captured.
- No trusted host key is needed in the default state.

### 4.2 Path if the transport is reachable

1. Attach a USB host to the device port and let the host enumerate the ADB FunctionFS gadget.
2. The host opens an ADB transport and sends `A_CNXN`.
3. Because the flag is zero, the daemon marks the transport authorised and replies with `A_CNXN`.
4. The host opens `shell:` and sends a command.
5. `adbd` executes `/bin/adb_shell`, which runs `/bin/sh -c <command>` as uid 0.

A network path would use the smartsocket request protocol instead of USB. That path was not observed and is not claimed.

### 4.3 If authentication is enabled

With `ADB_AUTH_ENABLE=1` and no `/mnt/UDISK/adb_keys`, the daemon denies every host: the key list is empty, every signature fails, and tokens are retried without a lockout. That is a denial-of-service condition for ADB, not an authentication bypass. Provisioning a valid key would enable the normal challenge-response flow, subject to the digest-convention caveat above.

## 5. Practical consequences

### Demonstrated

- `adbd` ran as uid 0 (PID 226) in the 2026-11-28 USB-configured boot; it was not running in the 2026-12-06 power-adapter boot.
- The FunctionFS endpoints `ep0`–`ep2` existed and were owned by `root:root` with mode `0600`.
- The runtime gadget IDs were `0x18d1/0x4ee1`.
- `/mnt/UDISK/adb_keys` was absent.
- The `adbd` binary contains `ADB_AUTH_ENABLE`, `ADB_AUTH_EXTERNAL_KEY_PATH`, `/mnt/UDISK/adb_keys`, and the `/bin/adb_shell` path.
- Static analysis confirmed the exact-`"1"` check and the `A_CNXN` authorisation branch.
- Runtime `netstat` showed no listener on 5037.
- The USB host tests did not enumerate `18d1:4ee1`; the two timed runs waited 60 seconds, and `adb devices` was empty.
- The runtime environment of `adbd` was not captured; the read returned HTTP 404.
- Root access to the device was separately confirmed through the `/getlogs` command injection, not through ADB.

### Inferred or not demonstrated

- That the runtime default is auth-off. This follows from the zero-initialised flag and the absence of any setter, but the environment was not read.
- That ADB is reachable in another USB mode, on another host controller, or after a configuration change.
- That the `0.0.0.0:5037` smartsocket is reachable from the Wi-Fi AP, or that it would grant a shell if reached.
- That any host obtained an ADB shell on this unit.
- Any impact on the phone or vehicle. None was demonstrated.

## 6. Validation method and status

**Static analysis.** The daemon is an ELF32 RISC-V executable built with Andes `XAndesPerf` custom instructions. A stock disassembler leaves 740 four-byte gaps and misses GP-relative string references. The analysis used:

```sh
llvm-objdump -d --triple=riscv32 \
  --mattr=+c,+m,+a,+f,+d,+xandesperf \
  --no-show-raw-insn bin/adbd
```

Function boundaries were taken from the ELF frame descriptions. The authentication flag, the `A_CNXN` branch, the key-loading path, the shell service, the USB FunctionFS initialisation, and the smartsocket bind were resolved and checked against the init scripts and application strings.

**Runtime observation.** In the 2026-11-28 USB-configured boot, `adbd` was PID 226 with uid 0; the USB host did not enumerate `18d1:4ee1`, `adb devices` was empty, and port 5037 was closed. In the 2026-12-06 power-adapter boot, `adbd` was not running; `/sys/class/android_usb/android0` and `/dev/usb-ffs/adb` were absent; `/mnt/UDISK/adb_keys` was absent; and port 5037 was closed. The runtime environment read was attempted and returned HTTP 404. Public evidence: E-014, E-026.

**2026-12-06 direct-USB function test.** With the dongle connected directly to the host, the host initially saw no USB device. Running `/etc/setusbfunc.sh adb 0x18d1 0x4ee1 0` created gadget `g1` with idVendor `0x18d1`, idProduct `0x4ee1`, functions `accessory.usb0` and `ffs.adb`, and started `adbd` as PID 427, uid 0. The UDC reported `not attached` and `current_speed: UNKNOWN`; the host saw no new USB device and `adb devices` was empty. After re-attaching on another port, the device rebooted; the gadget was gone, the UDC still reported `not attached`, and the host still saw no device. This confirms the daemon starts as root when the function is switched, but host access was blocked at the USB data path. Public evidence: E-028.

**Status.** Statically confirmed; dynamic access not established.

**Limitations.** The runtime flag value is unknown. Only the tested USB mode and host setup were exercised. FEL, fastboot, and recovery paths were not exercised. The property stubs make static prediction of the privilege drop unreliable, so the root observation is empirical rather than a proof of the intended code path.

## 7. Sanitized evidence

Public evidence paths are reserved under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/) and [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/). Original artifacts are withheld under the P2/P3 classes described in [`../evidence/README.md`](../evidence/README.md). No raw key material, host path, or session data is reproduced here.

| Legacy ID | What it supports | Provenance (workspace-relative package) |
|---|---|---|
| F16 | `adbd` root, endpoints, absent `adb_keys`, root shell script | `03-dynamic/live-capture/adb-check-20261128-192419/` (`ps_adbd.txt`, `usb_ffs.txt`, `adb_keys.txt`, `gadget_ids.txt`) |
| F33 | Auth disabled by default in the binary; no setter in scripts or app | `01-extracted/rootfs-base/bin/adbd`; init scripts; `notes/adb-auth-analysis.md` |
| F34 | Root daemon and shell services | Runtime capture above; `bin/adb_shell` |
| F35 | Static `0.0.0.0:5037` bind; no runtime listener | `notes/adb-auth-analysis.md`; `03-dynamic/live-capture/wifi-recon-20261128-202238/netstat.txt` |
| F40 | USB and network ADB tests were negative | `03-dynamic/live-capture/adb-test-20261128-201745/`, `...-201907/`, `...-202029/`; `wifi-recon-20261128-202238/` |

### What was and was not observed

| Observation | Result | Evidence class |
|---|---|---|
| `adbd` process, uid 0 | Observed (PID 226) in the 2026-11-28 USB boot; not running in the 2026-12-06 power-adapter boot | Runtime |
| 2026-12-06 direct-USB function test | Gadget `g1` `18d1:4ee1`; `adbd` PID 427 root; UDC `not attached`; host saw no device | `E-028` |
| FunctionFS `ep0`–`ep2` present, `root:root 0600` | Observed | Runtime |
| Gadget IDs `0x18d1/0x4ee1` | Observed | Runtime |
| `/mnt/UDISK/adb_keys` | Absent | Runtime |
| `ADB_AUTH_ENABLE` literal in `adbd` | Present | Static |
| Exact-`"1"` comparison and `A_CNXN` gate | Present | Static |
| Script or app that sets `ADB_AUTH_ENABLE` | None found | Static |
| Runtime `ADB_AUTH_ENABLE` value | Not captured (HTTP 404) | Negative runtime |
| `:5037` listener | Not present | Runtime |
| USB `18d1:4ee1` enumeration | Not observed; timed runs waited 60 s | Negative runtime |
| `adb devices` | Empty | Negative runtime |
| Host ADB access | Not established | Negative runtime |
| Root access through `/getlogs` | Confirmed (separate finding) | Runtime |

### Static versus runtime

```mermaid
flowchart TB
  subgraph STATIC["Static code path (disassembly and scripts)"]
    direction TB
    S1["setusbfunc.sh adb branch<br/>creates ffs.adb and starts adbd"] --> S2["adbd runs as root"]
    S2 --> S3{"ADB_AUTH_ENABLE<br/>exactly the string 1?"}
    S3 -->|"No: flag is zero-initialised and unset by scripts"| S4["A_CNXN accepted<br/>transport marked authorised"]
    S3 -->|"Yes"| S5["A_AUTH token sent<br/>20 random bytes"]
    S5 --> S6{"Matching RSA-2048 key<br/>in /mnt/UDISK/adb_keys?"}
    S6 -->|"No file: key list empty"| S7["Every signature fails<br/>host denied, no prompt"]
    S6 -->|"Yes"| S8["Host authorised"]
    S4 --> S9["adb shell service<br/>execl /bin/adb_shell"]
    S8 --> S9
    S9 --> S10["/bin/sh -c command<br/>uid 0"]
    R0["Root path also installs smartsocket<br/>tcp:5037 bound to 0.0.0.0 (static)"]
  end
  subgraph RUNTIME["Runtime observations (2026-11-28)"]
    direction TB
    R1["adbd PID 226, uid 0: observed"]
    R2["FunctionFS ep0-ep2 root:root 0600: observed"]
    R3["Gadget IDs 18d1:4ee1: observed"]
    R4["/mnt/UDISK/adb_keys absent: observed"]
    R5["USB host: 18d1:4ee1 not enumerated"]
    R6["adb devices: empty"]
    R7["netstat: no listener on 5037"]
    R8["/proc/226/environ: HTTP 404<br/>runtime flag value not captured"]
  end
  S4 -.->|"would need a reachable ADB transport"| R6
  R0 -.->|"not observed at runtime"| R7
```

## 8. Remediation

### Immediate

- Do not start `adbd` in production firmware. Remove the `adb` branch from the USB mode switch, or make it unreachable outside a documented debug build.
- If ADB is required, make authentication mandatory at build time and remove the auth-off path. Do not rely on an environment variable that defaults to off.
- Move trusted host keys out of `/mnt/UDISK` into a read-only, integrity-protected location. Provision them during manufacturing, not through a writable user filesystem.
- Remove the `tcp:5037` listener from the production build, or bind it to loopback and disable it by default.
- Disable or remove the `root:` and `tcpip:` services from production builds.

### Short-term

- Replace the two-instruction `property_get`/`property_set` stubs so the privilege-drop logic behaves deterministically, and drop to an unprivileged user when the build is not debuggable.
- Add a build-time assertion that `ADB_AUTH_ENABLE` cannot be unset and that a key file is present before the daemon starts.
- Require an on-device or framework approval step for new hosts, and do not accept a host key based only on possession of the USB cable.
- Add logging and rate limiting for authentication failures, while avoiding disclosure of key material.
- Test the gadget on the supported host controllers and USB modes, and document which modes expose ADB.

### Long-term

- Separate production and debug firmware, sign both, and enforce verified boot so a debug image cannot be substituted (`SBX-2026-07`).
- Store host-authorisation state and device identity in a secure element, TEE, or OTP-backed store rather than a writable JFFS2 partition.
- Treat the USB device port as an external attack surface: define a minimal production gadget, disable unused functions, and fuzz the ADB transport and smartsocket paths.
- Add a regression test that fails the build if the auth flag is zero-initialised without a mandatory key source.

## 9. Disclosure status

No CVE ID was assigned in the source material. No vendor response or coordinated disclosure timeline is recorded in this repository. The finding is published as part of the public research release without the private artifacts. The values and captures that could identify a host or a device remain withheld under the P2/P3 publication classes.

## 10. References

- [CWE-306: Missing Authentication for Critical Functionality](https://cwe.mitre.org/data/definitions/306.html)
- [CWE-287: Improper Authentication](https://cwe.mitre.org/data/definitions/287.html)
- [CWE-1188: Initialization of a Resource with an Insecure Default](https://cwe.mitre.org/data/definitions/1188.html)
- [MITRE EMB3D](https://emb3d.mitre.org/), version 2.0.2; see [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md)
- [CVSS v4.0 specification](https://www.first.org/cvss/v4.0/); see [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md)
- [OWASP IoT Security Testing Guide](https://owasp.org/www-project-iot-security-testing-guide/); see [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md)
- [Android Debug Bridge](https://developer.android.com/tools/adb)
- [AOSP adb source tree](https://android.googlesource.com/platform/packages/modules/adb/)
- Repository data: [`../data/findings.csv`](../data/findings.csv), [`../data/references.csv`](../data/references.csv)
- Legacy analysis: `notes/adb-auth-analysis.md` (private workspace, not published)

## 11. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version for the SmartBox HW501 research repository. |
