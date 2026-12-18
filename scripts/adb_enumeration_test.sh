#!/bin/bash
# Read-only ADB enumeration test.
#
# Checks whether the host sees an ADB USB gadget and whether port 5037 is
# listening. It does not install packages, change USB functions, or modify the
# device.
#
# Usage:
#   scripts/adb_enumeration_test.sh --execute [--out DIR]
set -u

EXECUTE=0
OUT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --execute) EXECUTE=1; shift ;;
    --out) OUT="${2:?output directory required}"; shift 2 ;;
    -h|--help) sed -n '1,16p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ "$EXECUTE" -ne 1 ]; then
  echo "DRY RUN. Re-run with --execute with the dongle connected by a data USB cable."
  exit 0
fi

if [ -z "$OUT" ]; then
  OUT="adb-enumeration-$(date +%Y%m%d-%H%M%S)"
fi
mkdir -p "$OUT"

{
  echo "date=$(date -Is)"
  echo "--- lsusb ---"
  lsusb 2>&1 || true
  echo "--- adb devices ---"
  timeout 15 adb devices -l 2>&1 || true
  echo "--- port 5037 ---"
  ss -lntp 2>/dev/null | grep -E ':5037\b' || echo "no 5037 listener"
  echo "--- recent USB messages ---"
  dmesg 2>/dev/null | tail -30 || echo "dmesg unavailable without privileges"
} | tee "$OUT/adb-enumeration.txt"

echo "done; output in $OUT"
