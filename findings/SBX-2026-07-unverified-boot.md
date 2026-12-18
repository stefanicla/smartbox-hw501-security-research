# SBX-2026-07 — No verified boot; unsigned modules loadable from a writable overlay

| Field | Value |
|---|---|
| Public ID | `SBX-2026-07` |
| Title | No verified boot; unsigned modules loadable from a writable overlay |
| Qualitative severity | High/Medium |
| Practical risk | An attacker with write access can persist through the writable overlay or bootloader environment; persistence was not tested end to end. |
| CVSS v4.0 | **Not scored.** The `cvss_vector` and `cvss_score` fields are blank in [`../data/findings.csv`](../data/findings.csv). The repository scoring policy does not assign a vector because the impact depends on an assumed physical or root path and on a persistence test that was not performed. See [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md). |
| Validation status | Statically confirmed; persistence untested |
| Confidence | Medium |
| Component | U-Boot / eGON.BT0 / `awbase.ko` / rootfs overlay |
| Affected version | uboot `20250829` dump / rootfs `20250829` |
| First seen | 2026-11-28 |
| CWE | [CWE-347](https://cwe.mitre.org/data/definitions/347.html) (primary); [CWE-494](https://cwe.mitre.org/data/definitions/494.html), [CWE-693](https://cwe.mitre.org/data/definitions/693.html) (secondary) |
| EMB3D threats (TID) | TID-201, TID-203 |
| EMB3D properties (PID) | PID-21, PID-231, PID-271 |
| EMB3D mitigations (MID) | MID-001, MID-002, MID-026, MID-030, MID-009, MID-010 |
| OWASP ISTG tests | ISTG-FW[INST]-CRYPT-001, ISTG-FW[UPDT]-CRYPT-004, ISTG-PROC-AUTHZ-002 |
| LINDDUN | None |
| Legacy references | F23, F30, F37, F38; F20/F24 supporting |
| Public report | `findings/SBX-2026-07-unverified-boot.md` |

## 1. Summary

No cryptographic verification of the boot chain was observed. The U-Boot environment contains `boot_normal`, `boot_recovery`, `boot_fastboot`, `selinux=0`, and `bootdelay=0`, but no `verify` or `secure` variable. The eGON.BT0 bootloader strings include FEL and crashdump paths, the phrase "not support rsa, use software if you need", and a software SHA routine. The kernel has `CONFIG_MODULE_SIG` unset, both shipped kernel modules are unsigned, and `awbase.ko` is loaded from `/etc`, which is backed by the writable JFFS2 overlay. `checkapp.sh` is a one-shot check five seconds after boot, not a watchdog.

Taken together, these facts mean that an attacker who already has root write access has a plausible boot-time persistence path: replace `/etc/awbase.ko` or an init script in the overlay, reboot, and the modified code runs as root. That path was not tested end to end. FEL, fastboot, and recovery interfaces are present in strings and environment but were not exercised. The full 16 MiB SPI flash was not read, and the SoC fuse state was not read.

The accurate conclusion is: **no verified boot observed; unsigned module loading from a writable overlay is statically confirmed; persistence is not demonstrated.** "No secure boot observed" is an absence finding. It is not proof that the hardware fuse cannot be provisioned, and it is not proof that the vendor has no verification in a component that was not examined.

## 2. Why this matters

Without a verified boot chain, the device cannot distinguish vendor code from modified code at reset. If an attacker can write the overlay, the bootloader environment, or a boot partition, the modification can survive reboots and run before any application control. The writable `/etc` overlay is especially direct: `rc.final` loads `awbase.ko` from it on every boot, and kernel module signing is disabled.

The finding does not establish that a bootkit was installed or that persistence was achieved. It establishes that the mechanisms that would prevent or detect such a change were not observed, and that at least one writable, boot-time code path exists. This is a defense-in-depth weakness that matters most after an initial root compromise, such as the confirmed `/getlogs` command injection (`SBX-2026-01`).

## 3. Technical root cause

### 3.1 Boot chain and partition layout

The runtime partition map and boot scripts describe the following chain:

| Stage | Partition | Role |
|---|---|---|
| eGON.BT0 | `mtd0` `uboot` (320 KiB) | First-stage bootloader |
| U-Boot | `mtd0` `uboot` | Second-stage bootloader; environment in `mtd1`/`mtd2` |
| Kernel | `mtd3` `boot` (4 MiB) | Linux 5.4.220, Android boot image |
| `/init` | `mtd5` `rootfs` (5 MiB, squashfs) | First-stage shell script |
| Overlay upper | `mtd6` `rootfs_data` (512 KiB, JFFS2) | Writable `/etc` and root overlay |
| Application | `mtd7` `app` (5 MiB, squashfs) | `CPAAProxyEx`, `UpdateServer`, Bluetooth stack |
| UDISK | `mtd8` `UDISK` (1 MiB, JFFS2) | Settings, keychain, Bluetooth cache, logs |

The boot sequence is eGON.BT0, then U-Boot, then the kernel, then `/init`, then BusyBox init, `rcS`, and `rc.final`. `rc.final` loads `/etc/awbase.ko`, starts `CPAAProxyEx`, starts `startap.sh`, and starts `checkapp.sh`.

### 3.2 U-Boot environment

The environment was read with `fw_printenv`. Its relevant entries are:

```
bootcmd=run setargs_nand boot_normal
boot_normal=sunxi_flash read 82000000 ${boot_partition};bootm 82000000
boot_recovery=sunxi_flash read 82000000 recovery;bootm 82000000
boot_fastboot=fastboot
bootdelay=0
selinux=0
boot_partition=boot
```

The `env` and `env-redund` partitions are 64 KiB each and byte-identical. No `verify`, `secure`, `signature`, or equivalent variable was present. The boot commands read an image and boot it; no verification command appears between the read and `bootm`. This is an environment-level observation. It does not by itself prove that U-Boot's `bootm` performs no internal check; the conclusion rests on the combination of the environment, the eGON strings, and the unsigned-module path.

`bootdelay=0` removes the interactive autoboot pause. That is not itself the weakness, but it reduces the opportunity to interrupt a normal boot from the console. `boot_fastboot=fastboot` defines a command string; it does not prove that the fastboot protocol is reachable from an external interface. `boot_recovery` reads a partition named `recovery`; whether that partition exists and whether the path is reachable were not established. `selinux=0` is passed into the kernel command line by `setargs_nand`.

### 3.3 eGON.BT0 strings

Strings from the dumped bootloader partition include:

- `<eGON.BT0`, identifying the Allwinner first-stage bootloader;
- `not support rsa, use software if you need`;
- `sunxi_sha_calc_with_software`;
- `early jump fel`, `eraly jump fel`, and `carshdump mode , jump fel`;
- `sunxi-secure`.

The RSA string suggests that RSA signature verification is not supported in this build and that a software path is used instead. The SHA string indicates a software SHA implementation. The FEL and crashdump strings identify alternate boot or debug paths. The `sunxi-secure` string shows that secure-boot-related code or naming exists in the image, but string presence alone does not show that a secure boot policy is provisioned or enforced.

These are static observations from a bootloader image. No bootloader code was executed, no fuse was read, and no alternate boot path was exercised.

### 3.4 Kernel module signing

The kernel configuration has `CONFIG_MODULE_SIG` unset. `CONFIG_MODVERSIONS` is also unset, so there is no symbol-CRC check. Both shipped modules were examined:

| Module | Path | Signing state |
|---|---|---|
| `8733bs.ko` | `/lib/modules/5.4.220/8733bs.ko` on the read-only squashfs | Unsigned; no `.module_sig` section |
| `awbase.ko` | `/etc/awbase.ko` on the writable overlay | Unsigned; no `.module_sig` section |

`rc.final` executes `insmod /etc/awbase.ko`. Because `/etc` is the overlay upper layer on `rootfs_data`, the module path is writable at runtime and persists across reboots. Replacing that file is a boot-time code-execution primitive if the attacker has root write access. The same applies to modifying `/etc/init.d/rc.final`, `/etc/startap.sh`, or `/etc/checkapp.sh`, all of which live on the writable overlay.

### 3.5 The writable overlay

Runtime mounts show:

```
/dev/root /rom squashfs ro,relatime
/dev/by-name/rootfs_data /overlay jffs2 rw,relatime
overlayfs:/overlay / overlay rw,noatime,lowerdir=/,upperdir=/overlay/upper,workdir=/overlay/workdir
```

The root filesystem is read-only squashfs, but the overlay merged over it is read-write. Any file written under `/` is stored in `/overlay/upper` on JFFS2. The overlay is not integrity-protected and is not covered by a verity or signature mechanism that was observed. If the `rootfs_data` mount fails, `/init` formats it and mounts an empty filesystem, which would erase the persisted changes; that recovery behaviour is not a security control.

### 3.6 `checkapp.sh` is not a watchdog

`checkapp.sh` sleeps five seconds, runs `pgrep` for the application name, and exits. If the application is running, it does nothing. If the application is absent, it copies `hostapd.conf`, starts a recovery AP, writes `/tmp/boxinfos.json`, and starts `/sbin/UpdateServer`. It does not loop and does not monitor the application after the first check. A crash after the five-second window is not detected or recovered by this script.

That matters for persistence because the recovery path is not a revalidation mechanism. It starts the same `UpdateServer` binary as the normal application partition, and the recovery AP uses the same `hostapd.conf`, including the product-wide default WPA2 passphrase (`SBX-2026-04`). The recovery server therefore inherits the unauthenticated API and command injection issues (`SBX-2026-01`, `SBX-2026-03`), but that is a separate finding.

## 4. Preconditions and attack path

### 4.1 Preconditions

- Root write access to the writable overlay, the U-Boot environment, or a boot partition. This can come from the confirmed `/getlogs` root command injection (`SBX-2026-01`), a physical flash procedure, an ADB root shell if reachable (`SBX-2026-05`), or a console shell if the physical UART is reachable.
- A reboot to trigger the modified boot path.
- For the bootloader paths, physical access to the relevant interface or the ability to write the U-Boot environment with `fw_setenv`.

### 4.2 Paths

1. **Overlay replacement.** With root, replace `/etc/awbase.ko` with an unsigned module, or modify `/etc/init.d/rc.final`, `/etc/startap.sh`, or `/etc/checkapp.sh`. The overlay stores the change on `rootfs_data`. On the next boot, `rc.final` loads the module or executes the script as root.
2. **U-Boot environment change.** With root, use `fw_setenv` to change `boot_partition`, `bootcmd`, `parts_clean`, or the A/B counters. This affects the next boot and can redirect or wipe partitions. Writing the environment was not tested.
3. **Boot partition replacement.** Flash a modified kernel or boot image through a bootloader interface or update path. The boot path does not verify the image. The final flash was not executed in this assessment.
4. **Alternate boot interface.** FEL, fastboot, or recovery could provide a way to write or boot an image. The strings and environment show the interfaces, but none was exercised.
5. **Update-path persistence.** The application update path accepts an unsigned image and writes the app partition (`SBX-2026-02`). The boot chain does not verify what that path writes.

### 4.3 If the overlay is erased

A failed `rootfs_data` mount causes `/init` to format the partition and mount it empty. A persistence mechanism stored only in the overlay would be lost in that case. A mechanism that corrupts the filesystem can therefore trigger its own removal, but that is not a reliable mitigation and does not protect the U-Boot environment or other partitions.

## 5. Practical consequences

### Demonstrated (static or runtime configuration)

- U-Boot environment contains `boot_normal`, `boot_recovery`, `boot_fastboot`, `selinux=0`, `bootdelay=0`, and `boot_partition=boot`; no `verify` or `secure` variable is present.
- `env` and `env-redund` are 64 KiB each and byte-identical.
- eGON.BT0 strings contain FEL/crashdump paths, "not support rsa, use software if you need", a software SHA routine, and `sunxi-secure`.
- `CONFIG_MODULE_SIG` is unset and `CONFIG_MODVERSIONS` is unset.
- `8733bs.ko` and `awbase.ko` are unsigned and have no `.module_sig` section.
- `rc.final` loads `awbase.ko` from `/etc`.
- `/etc` is on the writable JFFS2 overlay, and the overlay root is mounted read-write.
- `checkapp.sh` performs a one-shot five-second check and exits.

### Inferred or not demonstrated

- That replacing `/etc/awbase.ko` or an init script persists across a reboot and executes attacker code. The primitive is statically clear; the end-to-end test was not performed.
- That FEL, fastboot, or recovery is reachable on a production unit.
- That the SoC fuse cannot be provisioned for secure boot. The fuse state was not read.
- That no verification exists anywhere in the boot chain. The examined evidence does not show verification, but a component that was not examined could contain it.
- That the full SPI flash is unprotected. Only the dumped partitions were examined; the full 16 MiB flash was not read.
- That a bootkit was installed or that any device was persistently compromised.

## 6. Validation method and status

**Static and configuration analysis.** The U-Boot environment was read with `fw_printenv` through the root command channel. The `uboot`, `env`, and `env-redund` partitions were dumped read-only and hashed. Bootloader strings were extracted and reviewed. The kernel IKCONFIG was decompressed and parsed for module-signing and related options. Both modules were inspected for a signature section and for signature-related strings. The rootfs scripts and mount table were reviewed for the overlay path and the `awbase.ko` load.

**Runtime observation.** The mount table confirms the JFFS2 overlay and UDISK mounts. The bootloader environment dump confirms the variable names and values. The 2026-12-06 validation read `/proc/cmdline` (`console=` empty, `loglevel=3`), `fw_printenv` (`loglevel=8`, `selinux=0`, no `verify`/`secure`), `/proc/mtd` (nine partitions with the expected sizes), and `mount` (app read-only SquashFS, UDISK read-write JFFS2, writable overlay). Public evidence: E-027. No reboot with a modified overlay or module was performed.

**Status.** Statically confirmed; persistence untested.

**Limitations.** No bootloader code was executed. FEL, fastboot, and recovery were not exercised. The full SPI flash and fuse state were not read. The presence or absence of a string is not proof of runtime behaviour. The persistence primitive was not tested end to end.

## 7. Sanitized evidence

Public evidence paths are reserved under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/) and [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/). Original bootloader images and full flash dumps are withheld under the P2/P3 classes described in [`../evidence/README.md`](../evidence/README.md).

| Legacy ID | What it supports | Provenance (workspace-relative package) |
|---|---|---|
| F23 | Unsigned modules; `awbase.ko` loaded from writable `/etc` overlay | `01-extracted/rootfs-base/etc/awbase.ko`; `lib/modules/5.4.220/8733bs.ko`; `etc/init.d/rc.final` |
| F30 | Persistence surfaces: JFFS2 overlay, unsigned module, U-Boot environment; one-shot `checkapp.sh` | `notes/rootfs-persistence.md`; rootfs scripts |
| F37 | U-Boot environment: recovery/fastboot paths, no verify/secure, `selinux=0`, `bootdelay=0` | `03-dynamic/live-capture/uboot-env-20261128-202311/fw_env.txt` |
| F38 | eGON.BT0 FEL/crashdump and no RSA secure boot observed | `00-original/device-dumps/uboot/uboot.bin` strings |
| F20/F24 (supporting) | Console root shell configuration and uncertain UART reachability | `01-extracted/rootfs-base/etc/inittab`; kernel analysis |

### Boot chain

```mermaid
flowchart TD
  RESET["Power-on / reset"] --> EGON["eGON.BT0 in mtd0"]
  EGON --> CHECK{"Boot signature<br/>verification observed?"}
  CHECK -->|"No: env has no verify/secure<br/>strings show software SHA and<br/>'not support rsa'"| UBOOT["U-Boot in mtd0"]
  UBOOT --> KERNEL["Kernel 5.4.220 in mtd3"]
  KERNEL --> INIT["/init from squashfs root mtd5"]
  INIT --> OVERLAY["/etc overlaid from rootfs_data<br/>JFFS2, read-write, mtd6"]
  OVERLAY --> RCFINAL["/etc/init.d/rc.final"]
  RCFINAL --> MOD["insmod /etc/awbase.ko<br/>unsigned module from writable overlay"]
  RCFINAL --> APP["CPAAProxyEx, startap.sh, checkapp.sh"]
  MOD -.->|"replace file and reboot:<br/>inferred persistence"| CODE["Boot-time code execution as root"]
  UBOOT -.->|"boot_recovery reads recovery"| REC["Recovery boot path<br/>not exercised"]
  UBOOT -.->|"boot_fastboot=fastboot"| FB["Fastboot path<br/>not exercised"]
  EGON -.->|"FEL/crashdump strings"| FEL["FEL path<br/>not exercised"]
```

### Persistence surfaces

| Surface | Size / type | Writable at runtime? | What persists there | Tested? |
|---|---|---|---|---|
| Root filesystem overlay | `rootfs_data`, 512 KiB JFFS2, upperdir `/overlay/upper` | Yes; overlay root is read-write | Files under `/`, including `/etc`, scripts, configs, and `/etc/awbase.ko` | Mount confirmed; modification and reboot not tested |
| UDISK | 1 MiB JFFS2 at `/mnt/UDISK` | Yes | Settings, keychain, Bluetooth cache, logs; `setusbfunc.sh` reads `serialnumber`; `adbd` uses `adb_keys` | Mount confirmed; not a boot-code path by itself |
| U-Boot environment | `env` and `env-redund`, 64 KiB each | Only through `fw_setenv` as root or the U-Boot console | `bootcmd`, `boot_partition`, `parts_clean`, A/B counters | Variables observed; writes not tested |
| `boot` partition | 4 MiB, mtd3 | Not mounted at runtime | Kernel image | Not modified |
| `app` partition | 5 MiB squashfs, mtd7 | Read-only at runtime; rewritten by the update flow | Application binaries and web assets | Update flow static only (`SBX-2026-02`) |
| `rootfs` partition | 5 MiB squashfs, mtd5 | Read-only at runtime | Base system | Not modified |
| FEL / fastboot / recovery | Bootloader interfaces | External, not established | Could rewrite or boot an alternate image | Not exercised |

## 8. Remediation

### Immediate

- Restrict physical access to the UART, USB boot pins, and any FEL or fastboot entry point on production units.
- If the hardware supports secure boot, provision the fuses during manufacturing and verify that the production bootloader rejects unsigned images. Do not rely on the absence of a verification string in a development build.
- Remove the writable overlay from the boot-time code path, or move `awbase.ko` and the init scripts to a read-only, integrity-protected partition.
- Enable kernel module signing and require a valid signature. At minimum, set `CONFIG_MODULE_SIG` and `CONFIG_MODULE_SIG_FORCE`, and build the shipped modules with the vendor key.
- Disable fastboot, FEL, and recovery in production firmware unless they are required and protected.

### Short-term

- Implement a verified boot chain from eGON through U-Boot, the kernel, the rootfs, and the app partition. Verify each stage before execution and fail closed.
- Use dm-verity or an equivalent read-only integrity mechanism for the rootfs and app partitions, with a signed hash tree.
- Authenticate and integrity-protect the overlay, or make `/etc` read-only and move only explicitly non-executable configuration to a writable partition.
- Add anti-rollback protection and a signed update path so an attacker cannot substitute an older or modified image (`SBX-2026-02`).
- Replace the one-shot `checkapp.sh` with a real watchdog if availability is required, and authenticate the recovery server.
- Audit the manufacturing and provisioning process so that debug interfaces are disabled and fuse state is recorded per unit.

### Long-term

- Establish a hardware root of trust and a key-management process for the boot chain, modules, and updates.
- Treat the device as an untrusted physical environment: assume an attacker can write the flash, and design detection and recovery accordingly.
- Add a post-boot attestation or integrity report that the application can verify before handling pairing secrets or vehicle traffic.
- Fuzz the bootloader and recovery interfaces, and include a secure-boot regression test in the release process.

## 9. Disclosure status

No CVE ID was assigned in the source material. No vendor response or coordinated disclosure timeline is recorded in this repository. The finding is published as an absence finding and a static persistence primitive, without the private bootloader images or full flash dumps. No persistence test, bootkit, or device compromise is claimed.

## 10. References

- [CWE-347: Improper Verification of Cryptographic Signature](https://cwe.mitre.org/data/definitions/347.html)
- [CWE-494: Download of Code Without Integrity Check](https://cwe.mitre.org/data/definitions/494.html)
- [CWE-693: Protection Mechanism Failure](https://cwe.mitre.org/data/definitions/693.html)
- [NIST SP 800-193: Platform Firmware Resiliency Guidelines](https://csrc.nist.gov/pubs/sp/800/193/final)
- [U-Boot documentation](https://docs.u-boot.org/)
- [Linux kernel module signing](https://docs.kernel.org/admin-guide/module-signing.html)
- [MITRE EMB3D](https://emb3d.mitre.org/); see [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md)
- [CVSS v4.0 specification](https://www.first.org/cvss/v4.0/); see [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md)
- [OWASP IoT Security Testing Guide](https://owasp.org/www-project-iot-security-testing-guide/); see [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md)
- Repository data: [`../data/findings.csv`](../data/findings.csv), [`../data/references.csv`](../data/references.csv)
- Legacy analysis: `notes/rootfs-persistence.md`, `notes/kernel-analysis.md` (private workspace, not published)

## 11. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version for the SmartBox HW501 research repository. |
