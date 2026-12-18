#!/bin/bash
# Scan the public repository for high-risk secrets and private paths.
# This is a convenience check, not a replacement for gitleaks or manual review.
#
# Usage:
#   scripts/sanitize_check.sh [--strict] [--denylist FILE]
#
# --denylist FILE  additional exact values, one per line, kept outside the repo.
# --strict         treat 64-hex strings and the default AP passphrase as errors.
set -u

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STRICT=0
DENYLIST=""

while [ $# -gt 0 ]; do
  case "$1" in
    --strict) STRICT=1; shift ;;
    --denylist) DENYLIST="${2:?denylist path required}"; shift 2 ;;
    -h|--help) sed -n '1,20p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

cd "$ROOT" || exit 2

HIGH=0
WARN=0

report() {
  local level="$1"; shift
  printf '%s %s\n' "$level" "$*"
  if [ "$level" = "FAIL" ]; then HIGH=1; else WARN=1; fi
}

# High-risk patterns.
for pattern in \
  'BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY' \
  '/home/claudio' \
  'claudio' \
  '([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}'
do
  hits=$(grep -RInE --exclude-dir=.git --exclude='LICENSE-CC-BY-4.0' --exclude='sanitize_check.sh' -- "$pattern" . 2>/dev/null || true)
  if [ -n "$hits" ]; then
    report FAIL "pattern: $pattern"
    printf '%s\n' "$hits" | head -20
  fi
done

# Exact private values, if supplied.
if [ -n "$DENYLIST" ] && [ -f "$DENYLIST" ]; then
  while IFS= read -r value; do
    [ -n "$value" ] || continue
    hits=$(grep -RInF --exclude-dir=.git -- "$value" . 2>/dev/null || true)
    if [ -n "$hits" ]; then
      report FAIL "denylisted value found"
      printf '%s\n' "$hits" | head -10
    fi
  done < "$DENYLIST"
fi

# Lower-confidence patterns: warn, or fail in strict mode.
for pattern in \
  '\b[0-9a-fA-F]{64}\b' \
  '88888888'
do
  hits=$(grep -RInE --exclude-dir=.git --exclude='LICENSE-CC-BY-4.0' --exclude='sanitize_check.sh' -- "$pattern" . 2>/dev/null || true)
  if [ -n "$hits" ]; then
    if [ "$STRICT" -eq 1 ]; then
      report FAIL "strict pattern: $pattern"
    else
      report WARN "pattern (review): $pattern"
    fi
    printf '%s\n' "$hits" | head -10
  fi
done

if [ "$HIGH" -ne 0 ]; then
  echo "sanitize check: FAIL" >&2
  exit 1
fi

if [ "$WARN" -ne 0 ]; then
  echo "sanitize check: warnings only" >&2
else
  echo "sanitize check: clean"
fi
exit 0
