# SBX-2026-08 — Unhardened kernel and exposed introspection interfaces

| Field | Value |
|---|---|
| Public ID | `SBX-2026-08` |
| Title | Unhardened kernel and exposed introspection interfaces |
| Qualitative severity | Medium/High |
| Practical risk | Weakens exploit mitigation and exposes kernel configuration and logs; no standalone kernel exploit was demonstrated. |
| CVSS v4.0 | **Not scored.** The `cvss_vector` and `cvss_score` fields are blank in [`../data/findings.csv`](../data/findings.csv). Hardening gaps have no standalone exploit; scoring the configuration would imply an attack that was not demonstrated. See [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md). |
| Validation status | Statically confirmed |
| Confidence | High |
| Component | Linux kernel 5.4.220 |
| Affected version | kernel `5.4.220` / build `20250909` |
| First seen | 2026-11-28 |
| CWE | [CWE-693](https://cwe.mitre.org/data/definitions/693.html) (primary); [CWE-1188](https://cwe.mitre.org/data/definitions/1188.html), [CWE-200](https://cwe.mitre.org/data/definitions/200.html) (secondary) |
| EMB3D threats (TID) | TID-206, TID-219, TID-224 |
| EMB3D properties (PID) | PID-23, PID-2322, PID-22 |
| EMB3D mitigations (MID) | MID-004, MID-012, MID-013, MID-086, MID-039 |
| OWASP ISTG tests | ISTG-MEM-INFO-005, ISTG-PROC-AUTHZ-002 |
| LINDDUN | None |
| Legacy references | F21, F22, F10 |
| Public report | `findings/SBX-2026-08-unhardened-kernel.md` |

## 1. Summary

The device runs Linux 5.4.220 on a 32-bit RISC-V Allwinner V821. The kernel is built with `CONFIG_EXPERT=y` and `CONFIG_MULTIUSER=n`, and it omits most of the exploit mitigations a modern Linux build would enable:

- no kernel address-space layout randomisation (KASLR);
- no kernel text/rodata write protection (W^X);
- no stack protector, FORTIFY_SOURCE, or hardened usercopy;
- no init-on-alloc/free, slab freelist randomisation or hardening, or page poisoning;
- no LSM, no seccomp, and no namespaces or user namespaces;
- no kernel module signature enforcement.

It also exposes introspection and attack-surface interfaces: dmesg is unrestricted, `/proc/config.gz` is built in, and debugfs, io_uring, and raw packet sockets are compiled. Some dangerous interfaces are off: `/dev/mem`, `/dev/kmem`, kexec, SysRq, kallsyms, and `/proc/kcore` are absent or disabled.

No standalone kernel exploit was demonstrated. There is no evidence of a kernel privilege escalation, a sandbox escape, or a memory-corruption exploit on this unit. The finding is a configuration and exposure finding: it weakens the kernel's resistance to exploitation and gives an attacker useful information about the build. The absence of a config symbol is not proof that the corresponding protection is absent at runtime in every code path, and several symbols are absent because the architecture or kernel version does not provide them.

## 2. Why this matters

Kernel hardening changes the cost and reliability of exploiting a memory-safety bug. Without KASLR, kernel addresses are predictable. Without W^X, a write primitive is easier to turn into code execution. Without a stack canary, FORTIFY, or hardened usercopy, common overflow classes are less likely to be detected. Without init-on-alloc/free, slab hardening, or page poisoning, stale heap and page contents are easier to reuse or leak.

The isolation gaps matter after a compromise. There is no LSM to confine a process, no seccomp to filter syscalls, and no namespace isolation to limit reach. Services already run as root, so a compromised service has broad access even before a kernel bug is involved.

The information exposure matters before an exploit. `/proc/config.gz` reveals the exact build configuration, and unrestricted dmesg can reveal addresses, driver state, and device behaviour. An attacker can use that to choose an exploit path and to tune it.

The finding does not claim that any of this was used. The confirmed root path on this unit was the application-level `/getlogs` command injection (`SBX-2026-01`), which does not need a kernel exploit. Kernel hardening is relevant to defense in depth, to post-exploitation persistence, and to any future unprivileged context.

## 3. Technical root cause

### 3.1 Build identity

The kernel identifies itself as:

```
Linux version 5.4.220 (masnuo@masnuo-masterserver)
(gcc version 10.4.0 (2024-02-02_nds32le-linux-glibc-v5d-bbc31ec98))
#1 PREEMPT Tue Sep 9 13:09:33 CST 2025
```

It is a 32-bit RISC-V `Image` with the `riscv,sv32` MMU and the `riscv,sun300iw1p1` platform. The embedded IKCONFIG was extracted and parsed; it is 104,134 bytes of text with 4,412 lines.

### 3.2 The key configuration choice

`CONFIG_EXPERT=y` exposes options that are normally hidden, and `CONFIG_MULTIUSER=n` removes the user and process isolation model that several security subsystems depend on. In Linux 5.4, `CONFIG_MULTIUSER=n` makes `CONFIG_SECURITY` unavailable, which in turn makes an LSM unavailable, and it makes `CONFIG_NAMESPACES` and `CONFIG_USER_NS` unavailable. The `CONFIG_LSM="lockdown,yama,loadpin,safesetid,integrity"` string in the config is therefore inert: no LSM code is built. The kernel binary contains no SELinux, AppArmor, Yama, or lockdown strings, which corroborates the config reading.

This is a deliberate trade-off in one direction: removing user namespaces also removes a class of user-namespace privilege-escalation bugs. It is a loss in the other direction: there is no mandatory access control, no syscall filtering, and no namespace isolation to contain a compromised process.

The three tables below form one inventory, split by category. **Present** means the control is enabled or the interface is built; **Off** means the option is not enabled; **Absent** means the symbol or interface is not in the build; **Weak** means a partial or default configuration; **Unknown** means the runtime state was not captured.

### 3.3 Missing exploit mitigations

| Control | Status | Evidence | Why it matters |
|---|---|---|---|
| Kernel ASLR | Off | `CONFIG_RANDOMIZE_BASE` absent; RISC-V 5.4 does not provide the option; dmesg has no `Kernel Offset:` line | Kernel text and data addresses are predictable, which makes ROP and data-only attacks easier to stage |
| Kernel text/rodata W^X | Off | `CONFIG_STRICT_KERNEL_RWX` and `CONFIG_DEBUG_RODATA` absent; dmesg reports "This architecture does not have kernel memory protection." | A write primitive can modify kernel code or read-only data instead of only corrupting heap objects |
| Stack protector | Off | `CONFIG_STACKPROTECTOR` absent; not provided by this RISC-V 5.4 tree | Stack overflows are not detected by a canary before the return address is used |
| FORTIFY_SOURCE | Off | Not set | Common libc-style buffer operations are not bounds-checked at compile time or run time |
| Hardened usercopy | Off | `# CONFIG_HARDENED_USERCOPY is not set` | `copy_to_user`/`copy_from_user` overflows are not bounded against the source or destination object |
| Init-on-alloc / init-on-free | Off | `INIT_STACK_NONE=y`; `INIT_ON_ALLOC_DEFAULT_ON` and `INIT_ON_FREE_DEFAULT_ON` not set; dmesg reports "mem auto-init: stack:off, heap alloc:off, heap free:off" | Heap and stack memory is not zeroed, so stale pointers, keys, and structures can survive and leak |
| Slab freelist randomisation / hardening | Off | `SLAB_FREELIST_RANDOM` and `SLAB_FREELIST_HARDENED` not set; `SLAB_MERGE_DEFAULT=y` | Heap grooming is easier and freelist corruption is harder to detect |
| Page poisoning | Off | `# CONFIG_PAGE_POISONING is not set` | Freed pages retain content, which helps use-after-free and information-leak attacks |
| VMAP_STACK | Off | Option absent from this tree | A kernel stack overflow can corrupt adjacent memory instead of hitting a guard page |
| Userspace ASLR | Weak | `CONFIG_ARCH_HAS_ELF_RANDOMIZE=y` but `CONFIG_COMPAT_BRK=y`, so the initial `randomize_va_space` value is 1 and the brk area is not randomised | Userspace addresses are more predictable, which helps ROP in a compromised process |

### 3.4 Missing isolation

| Control | Status | Evidence | Why it matters |
|---|---|---|---|
| LSM (SELinux, AppArmor, Yama, lockdown) | Off | `CONFIG_MULTIUSER` not set, so `CONFIG_SECURITY` is unavailable; `DEFAULT_SECURITY_DAC=y`; no LSM strings in the binary | There is no mandatory access control to confine a compromised service or limit its reach |
| seccomp | Off | `# CONFIG_SECCOMP is not set` | A process can make any syscall the kernel exposes; there is no per-process syscall filter |
| Namespaces / user namespaces | Off | `CONFIG_MULTIUSER` not set, so `CONFIG_NAMESPACES` and `CONFIG_USER_NS` are unavailable | There is no namespace isolation for services or containers; all processes share the same view |
| Kernel module signing | Off | `# CONFIG_MODULE_SIG is not set`; both shipped modules are unsigned | Root can load an arbitrary module, which is a boot-time and runtime persistence primitive (`SBX-2026-07`) |
| Module versioning | Off | `# CONFIG_MODVERSIONS is not set` | Symbol CRC checks are absent; module ABI mismatches are less likely to be caught |
| Static usermodehelper | Off | `# CONFIG_STATIC_USERMODEHELPER is not set` | After root compromise, the `/sbin/modprobe` path can be overwritten to influence kernel-initiated helper execution |
| Audit subsystem | Off | `# CONFIG_AUDIT is not set` | Security-relevant events are not recorded by the kernel audit subsystem |

### 3.5 Exposure and attack surface

| Interface | Status | Evidence | Why it matters |
|---|---|---|---|
| dmesg restriction | Off | `SECURITY_DMESG_RESTRICT` unavailable without `CONFIG_SECURITY`; sysctl default `dmesg_restrict=0` inferred | Kernel logs can reveal addresses, driver state, and device behaviour |
| `/proc/config.gz` | Present; runtime permissions unknown | `CONFIG_IKCONFIG=y`, `CONFIG_IKCONFIG_PROC=y` | The build configuration is exposed by the kernel; if readable, it reveals which mitigations are missing |
| debugfs | Present (compiled); mount state unknown | `CONFIG_DEBUG_FS=y`, `BLK_DEBUG_FS=y` | Debug interfaces can expose kernel internals if mounted and accessible |
| io_uring | Present (compiled) | `CONFIG_IO_URING=y` | Adds a large, historically bug-prone syscall surface |
| Raw packet sockets | Present (compiled) | `CONFIG_PACKET=y` | Allows packet sniffing and injection for a process with the required capability |
| BPF syscall | Off | `CONFIG_BPF=y` but `# CONFIG_BPF_SYSCALL is not set` | The eBPF syscall surface is not available, which reduces one attack path |
| kptr_restrict | Weak / default 0 inferred | Sysctl string present; runtime value not read; `KALLSYMS` is off, which limits the leak | Kernel pointer values may be printed, but symbol resolution is limited |

### 3.6 Positive controls

Some hardening is present or some dangerous interfaces are absent:

| Control | Status | Evidence | Effect |
|---|---|---|---|
| MMU | Present | `riscv,sv32` | Provides process address-space separation |
| `THREAD_INFO_IN_TASK` | Present | `=y` | Removes `thread_info` from the kernel stack |
| `/dev/mem`, `/dev/kmem` | Absent | `# CONFIG_DEVMEM is not set`, `# CONFIG_DEVKMEM is not set` | Limits direct physical-memory access from userland |
| kexec | Off | Not set | Prevents a kexec-based boot path |
| Magic SysRq | Off | `# CONFIG_MAGIC_SYSRQ is not set` | Removes the SysRq command surface |
| Kallsyms / `/proc/kcore` | Off | `# CONFIG_KALLSYMS is not set`, `# CONFIG_PROC_KCORE is not set` | Limits symbol and kernel-memory disclosure |

## 4. Preconditions and attack path

### 4.1 Preconditions

- A memory-corruption or logic bug in a kernel interface reachable by the attacker. Candidate surfaces include the network stack, the USB gadget and host drivers, the Bluetooth stack, io_uring, filesystem parsers, and raw packet sockets. None was demonstrated.
- For the introspection exposure, some local ability to read `/proc/config.gz` or dmesg. The runtime permissions and sysctl values were not captured; the exposure follows from the build configuration.
- For the isolation gaps to matter, a process that is already compromised or a service that handles attacker-controlled input.

### 4.2 Attack path

There is no demonstrated kernel attack path. A plausible chain would be:

1. Reach a kernel bug through a network, USB, Bluetooth, or local interface.
2. Use the missing mitigations to make the exploit reliable: predictable addresses, writable kernel text, weak heap protections.
3. Use the absence of an LSM, seccomp, or namespaces to retain access and move through the system.
4. Use unsigned module loading or the writable overlay to persist (`SBX-2026-07`).

Steps 1 and 2 were not performed. The confirmed root path on this unit was the application-level command injection, which does not require a kernel bug. The kernel gaps are therefore a force multiplier and a defense-in-depth weakness, not a demonstrated initial-access vector.

## 5. Practical consequences

### Demonstrated (static configuration)

- Kernel 5.4.220 with `CONFIG_EXPERT=y` and `CONFIG_MULTIUSER=n`.
- No KASLR, kernel W^X, stack protector, FORTIFY_SOURCE, hardened usercopy, init-on-alloc/free, slab freelist hardening, page poisoning, or VMAP_STACK.
- No LSM, seccomp, namespaces, or user namespaces.
- Module signing and module versioning off.
- dmesg unrestricted by policy, `/proc/config.gz` built in, debugfs and io_uring compiled, raw packet sockets compiled.
- `/dev/mem`, `/dev/kmem`, kexec, SysRq, kallsyms, and `/proc/kcore` absent or off.
- Runtime dmesg lines confirm the memory-protection and auto-init state.

### Inferred or not demonstrated

- That any of these gaps can be combined into a working kernel exploit on this device.
- That debugfs is mounted or accessible at runtime.
- That io_uring or raw packet sockets are reachable from an attacker-controlled context.
- That dmesg or `/proc/config.gz` is readable by an unprivileged user. The build configuration exposes them; runtime permissions were not captured.
- That a kernel privilege escalation, sandbox escape, or persistent kernel compromise occurred. None was observed.
- That the absence of a config symbol proves the protection is absent in every runtime path. Several symbols are omitted because of architecture or version constraints.

## 6. Validation method and status

**Static configuration analysis.** The kernel image was extracted from the Android boot image, the LZ4 frame was decompressed, and the embedded IKCONFIG was located and decompressed. The 104,134-byte configuration was parsed for the hardening, isolation, module, and exposure options listed above. The kernel binary was searched for LSM, SELinux, AppArmor, and lockdown strings, and for URLs, IP addresses, reverse-shell strings, and hardcoded credentials. Runtime dmesg from a pre-existing capture was used to corroborate the memory-protection and auto-init lines.

**Supporting ELF inventory.** The userspace hardening inventory (legacy F10) records non-PIE executables, no stack canaries, partial RELRO, and NX in the application binaries. That is separate from the kernel configuration but supports the overall picture of a minimally hardened build.

**Status.** Statically confirmed.

**Limitations.** No kernel or module binary was executed. No disassembly or data-flow review of the kernel was performed. Runtime sysctl values (`dmesg_restrict`, `kptr_restrict`, `randomize_va_space`) and the debugfs mount state were inferred from the config and defaults, not read live. Several symbols are absent because `CONFIG_EXPERT=y` and `CONFIG_MULTIUSER=n` hide them, or because RISC-V 5.4 does not provide them; their "off" status is therefore a config and architecture inference, corroborated by binary strings where possible. The absence of suspicious strings is not proof that no logic-level backdoor exists.

## 7. Sanitized evidence

Public evidence paths are reserved under [`../evidence/sanitized/excerpts/`](../evidence/sanitized/excerpts/) and [`../evidence/sanitized/hashes/`](../evidence/sanitized/hashes/). The kernel image and full configuration are withheld under the P2/P3 classes described in [`../evidence/README.md`](../evidence/README.md). The excerpts below are configuration lines and dmesg lines, not secrets.

### Configuration excerpt

```
CONFIG_EXPERT=y
# CONFIG_MULTIUSER is not set

CONFIG_IKCONFIG=y
CONFIG_IKCONFIG_PROC=y
CONFIG_DEBUG_FS=y
CONFIG_IO_URING=y
CONFIG_PACKET=y

# CONFIG_MODULE_SIG is not set
# CONFIG_MODVERSIONS is not set
# CONFIG_STATIC_USERMODEHELPER is not set
# CONFIG_SECCOMP is not set
# CONFIG_HARDENED_USERCOPY is not set
# CONFIG_INIT_ON_ALLOC_DEFAULT_ON is not set
# CONFIG_INIT_ON_FREE_DEFAULT_ON is not set
# CONFIG_SLAB_FREELIST_RANDOM is not set
# CONFIG_SLAB_FREELIST_HARDENED is not set
# CONFIG_PAGE_POISONING is not set
# CONFIG_KALLSYMS is not set
# CONFIG_PROC_KCORE is not set
# CONFIG_MAGIC_SYSRQ is not set
# CONFIG_DEVMEM is not set
# CONFIG_DEVKMEM is not set
```

### Runtime dmesg excerpt

```
mem auto-init: stack:off, heap alloc:off, heap free:off
This architecture does not have kernel memory protection.
```

### Legacy evidence map

| Legacy ID | What it supports | Provenance (workspace-relative package) |
|---|---|---|
| F21 | Kernel lacks KASLR, W^X, stack protector, FORTIFY, hardened usercopy, LSM, seccomp, and user namespaces | `02-static/kernel/kernel-config`; `notes/kernel-analysis.md` |
| F22 | `/proc/config.gz` and dmesg exposed; debugfs, io_uring, raw sockets compiled | `02-static/kernel/kernel-config` |
| F10 (supporting) | Application ELF hardening inventory: non-PIE, no canary, partial RELRO | `notes/components-cves.md`; extracted binaries |

## 8. Remediation

### Immediate

- Restrict `/proc/config.gz` and dmesg to privileged users, or remove IKCONFIG_PROC from production builds.
- Mount debugfs only when a specific diagnostic task requires it, and unmount it otherwise.
- Disable io_uring and raw packet sockets in builds that do not need them. If raw sockets are required, restrict `CAP_NET_RAW`.
- Enable module signing and `CONFIG_MODULE_SIG_FORCE`, and sign the shipped modules (`SBX-2026-07`).
- Enable `INIT_ON_ALLOC_DEFAULT_ON`, `INIT_ON_FREE_DEFAULT_ON`, `SLAB_FREELIST_RANDOM`, `SLAB_FREELIST_HARDENED`, and `PAGE_POISONING` where the kernel supports them.
- Keep `/dev/mem`, `/dev/kmem`, kexec, SysRq, kallsyms, and `/proc/kcore` disabled.

### Short-term

- Move to a supported kernel branch and enable the RISC-V mitigations that become available: KASLR, strict kernel RWX, VMAP_STACK, stack protector, and FORTIFY_SOURCE.
- Enable an LSM and seccomp. If `CONFIG_MULTIUSER=n` is retained deliberately, document the trade-off and compensate with a narrower service model; otherwise enable user separation and apply an LSM policy.
- Build with a hardening baseline such as the Kernel Self Protection Project recommendations, and add a config regression test that fails on missing mitigations.
- Replace the stubbed `property_get`/`property_set` implementation and remove unnecessary root services.
- Apply a seccomp profile to network-facing daemons once seccomp is enabled, and run them as unprivileged users where possible.

### Long-term

- Treat the kernel as part of the trusted computing base: patch it on a defined cadence, track CVEs, and maintain a supported vendor branch.
- Fuzz the reachable kernel interfaces, especially USB, Bluetooth, network, io_uring, and filesystem parsers.
- Combine kernel hardening with verified boot (`SBX-2026-07`) and a minimal production rootfs.
- Add runtime attestation or integrity reporting so a modified kernel or module is detectable.
- Reassess the `CONFIG_MULTIUSER=n` choice: it removes user-namespace attack surface but also removes LSM and namespace isolation. The decision should be explicit and documented, not an accident of the build.

## 9. Disclosure status

No CVE ID was assigned in the source material. No vendor response or coordinated disclosure timeline is recorded in this repository. The finding is published as a configuration and exposure finding. No kernel exploit, privilege escalation, or device compromise is claimed. The full kernel image and configuration remain withheld; only the sanitized config and dmesg excerpts above are published.

## 10. References

- [CWE-693: Protection Mechanism Failure](https://cwe.mitre.org/data/definitions/693.html)
- [CWE-1188: Initialization of a Resource with an Insecure Default](https://cwe.mitre.org/data/definitions/1188.html)
- [CWE-200: Exposure of Sensitive Information to an Unauthorized Actor](https://cwe.mitre.org/data/definitions/200.html)
- [Linux kernel documentation](https://docs.kernel.org/)
- [Kernel Self Protection Project](https://kspp.github.io/)
- [MITRE EMB3D](https://emb3d.mitre.org/); see [`../mappings/mitre-emb3d.md`](../mappings/mitre-emb3d.md)
- [CVSS v4.0 specification](https://www.first.org/cvss/v4.0/); see [`../mappings/cvss-v4.md`](../mappings/cvss-v4.md)
- [OWASP IoT Security Testing Guide](https://owasp.org/www-project-iot-security-testing-guide/); see [`../mappings/owasp-istg.md`](../mappings/owasp-istg.md)
- Repository data: [`../data/findings.csv`](../data/findings.csv), [`../data/references.csv`](../data/references.csv)
- Legacy analysis: `notes/kernel-analysis.md`, `notes/components-cves.md` (private workspace, not published)

## 11. Change history

| Date | Change |
|---|---|
| 2026-12-06 | Initial public version for the SmartBox HW501 research repository. |
