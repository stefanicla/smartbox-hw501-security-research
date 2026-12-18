# Scripts

These scripts support reproduction of the published methodology. They are not a
turnkey exploit kit. Several interact with a physical device and require an
explicit `--execute` flag; read the script and this page before running them.

## Safety rules

- Test only a device you own or have written permission to test.
- Use an isolated lab network. Do not expose the device to the internet.
- Do not run extracted firmware binaries on the host.
- The firmware and extracted files are untrusted data. Treat them as data only.
- The `getlogs` script writes one benign marker in volatile RAM and removes it.
  It has no general command-execution mode.
- The scripts do not modify firmware, persistent storage, licensing, or the
  bootloader.
- Restore the host's Wi-Fi, routes, firewall, and processes after a test.

## Dependencies

| Script | Needs |
|---|---|
| `verify_hashes.py` | Python 3.8+ |
| `extract_app_image.sh` | `unsquashfs` from squashfs-tools |
| `extract_iocs.py` | Python 3.8+, `strings` |
| `decompress_kernel_lz4.py` | Python 3.8+, `lz4` Python package |
| `getlogs_validate.sh` | `bash`, `curl`, `python3`; optionally `nmcli` for `--connect` |
| `adb_enumeration_test.sh` | `bash`, `adb`, `lsusb`, `ss`; `dmesg` optional |
| `traffic_capture.sh` | root, `tcpdump`, `ip`, `iptables`, `sysctl` |
| `sanitize_check.sh` | `grep` |
| `check_framework_ids.py` | Python 3.8+; `cvss` optional but recommended |
| `check_publication.py` | Python 3.8+ |

## Scripts

### `verify_hashes.py`

Verifies a `sha256sum`-format manifest without modifying files.

```sh
python3 scripts/verify_hashes.py evidence/sanitized/hashes/firmware-sha256.txt
```

### `extract_app_image.sh`

Extracts a SquashFS app image with `unsquashfs`. The output directory must be
empty unless `--force` is used.

```sh
scripts/extract_app_image.sh app.img /tmp/sbx-app
```

### `extract_iocs.py`

Extracts URLs, IPv4 addresses, domains, emails, MACs, private-key markers, and
shell/diagnostic strings. Use `--redact` for any output that leaves the private
workspace.

```sh
python3 scripts/extract_iocs.py /tmp/sbx-app /tmp/sbx-iocs --redact
```

### `decompress_kernel_lz4.py`

Decompresses an LZ4-framed kernel and records input/output hashes.

```sh
python3 scripts/decompress_kernel_lz4.py boot.lz4 /tmp/sbx-kernel
```

### `getlogs_validate.sh`

Benign validation of the `/getlogs` command injection. It writes one marker in
`/tmp/boxupdate`, downloads it, and removes it. It requires `--execute` and an
output directory. `--connect` optionally joins the AP using `SBX_SSID` and
`SBX_PSK`; without it, the host must already be on the AP.

```sh
SBX_OUT=/tmp/sbx-getlogs scripts/getlogs_validate.sh --execute
```

### `adb_enumeration_test.sh`

Read-only check for an ADB USB gadget and a 5037 listener. It does not change
USB functions or install packages.

```sh
scripts/adb_enumeration_test.sh --execute --out /tmp/sbx-adb
```

### `traffic_capture.sh`

Captures on the Wi-Fi interface. `--nat` is optional and adds/removes only the
rules it needs. Run as root.

```sh
sudo scripts/traffic_capture.sh --execute --out /tmp/sbx-capture --duration 240
```

### `sanitize_check.sh`

Scans for high-risk patterns and private paths. A private exact-value denylist
can be supplied from outside the repository.

```sh
scripts/sanitize_check.sh --denylist ~/private-denylist.txt
```

### `check_framework_ids.py`

Validates every CWE, EMB3D, and ISTG identifier against the pinned lists and
checks the CVSS vectors.

```sh
python3 scripts/check_framework_ids.py
```

### `check_publication.py`

Checks Markdown links and anchors, finding/report consistency, forbidden file
types, oversized files, absolute home paths, and evidence-index paths.

```sh
python3 scripts/check_publication.py
```

## Publication gate

```sh
python3 scripts/check_framework_ids.py
python3 scripts/check_publication.py
scripts/sanitize_check.sh
gitleaks detect --source . -v
```

`check_publication.py` and `check_framework_ids.py` are structural checks. They
do not prove the absence of secrets. A manual review and a secret scanner are
still required.
