#!/bin/bash
# Extract a SquashFS app image with unsquashfs.
#
# The firmware is untrusted data. This script only extracts files; it does not
# execute anything from the image.
#
# Usage:
#   scripts/extract_app_image.sh app.img outdir [--force]
set -u

if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ] || [ $# -lt 2 ]; then
  sed -n '1,12p' "$0"
  exit 0
fi

IMG="$1"
OUT="$2"
FORCE="${3:-}"

if [ ! -f "$IMG" ]; then
  echo "input not found: $IMG" >&2
  exit 2
fi
if ! command -v unsquashfs >/dev/null 2>&1; then
  echo "unsquashfs not found; install squashfs-tools" >&2
  exit 2
fi
if [ -e "$OUT" ] && [ -n "$(ls -A "$OUT" 2>/dev/null)" ] && [ "$FORCE" != "--force" ]; then
  echo "output directory is not empty: $OUT (use --force to replace)" >&2
  exit 2
fi

echo "WARNING: the image is untrusted. Do not execute extracted binaries." >&2
rm -rf "$OUT"
unsquashfs -no-xattrs -d "$OUT" "$IMG"
echo "extracted to $OUT"
