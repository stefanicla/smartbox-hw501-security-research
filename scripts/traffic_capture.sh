#!/bin/bash
# Capture traffic on the Wi-Fi interface, optionally NATing the device to the
# host Ethernet interface.
#
# Usage (root):
#   scripts/traffic_capture.sh --execute --out DIR [--duration 240]
#                              [--wifi wlan0] [--wan eno1] [--nat]
#
# Without --nat the script only captures; it does not change forwarding or
# iptables. With --nat it adds only the rules that are absent and removes only
# the rules it added.
set -u

EXECUTE=0
OUT=""
DURATION=240
WIFI="wlan0"
WAN="eno1"
NAT=0

while [ $# -gt 0 ]; do
  case "$1" in
    --execute) EXECUTE=1; shift ;;
    --out) OUT="${2:?output directory required}"; shift 2 ;;
    --duration) DURATION="${2:?seconds required}"; shift 2 ;;
    --wifi) WIFI="${2:?interface required}"; shift 2 ;;
    --wan) WAN="${2:?interface required}"; shift 2 ;;
    --nat) NAT=1; shift ;;
    -h|--help) sed -n '1,18p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ "$EXECUTE" -ne 1 ]; then
  echo "DRY RUN. Re-run with --execute as root after reading scripts/README.md."
  echo "out=${OUT:-<unset>} duration=$DURATION wifi=$WIFI wan=$WAN nat=$NAT"
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root (for example: sudo $0 ...)" >&2
  exit 2
fi
if [ -z "$OUT" ]; then
  echo "--out is required" >&2
  exit 2
fi
mkdir -p "$OUT"
OWNER="${SUDO_USER:-$(id -un)}"
chown -R "$OWNER":"$OWNER" "$OUT" 2>/dev/null || true

PCAP="$OUT/dongle-traffic.pcap"
LOG="$OUT/tcpdump.log"
STATE="$OUT/net-state.txt"
OLD_FORWARD="$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)"
NAT_ADDED=0
FWD_OUT=0
FWD_IN=0
TCPPID=""

cleanup() {
  if [ -n "$TCPPID" ]; then
    kill "$TCPPID" 2>/dev/null || true
    wait "$TCPPID" 2>/dev/null || true
  fi
  if [ "$FWD_OUT" -eq 1 ]; then
    iptables -D FORWARD -i "$WIFI" -o "$WAN" -j ACCEPT 2>/dev/null || true
  fi
  if [ "$FWD_IN" -eq 1 ]; then
    iptables -D FORWARD -i "$WAN" -o "$WIFI" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
  fi
  if [ "$NAT_ADDED" -eq 1 ]; then
    iptables -t nat -D POSTROUTING -o "$WAN" -j MASQUERADE 2>/dev/null || true
  fi
  if [ "$NAT" -eq 1 ] && [ "$OLD_FORWARD" != "1" ]; then
    sysctl -w net.ipv4.ip_forward="$OLD_FORWARD" >/dev/null 2>&1 || true
  fi
  date -Is > "$OUT/done"
}
trap cleanup EXIT INT TERM

{
  echo "date=$(date -Is)"
  echo "wifi=$WIFI wan=$WAN duration=$DURATION nat=$NAT"
  echo "--- addresses ---"; ip -br addr
  echo "--- routes ---"; ip route
  echo "--- iptables nat ---"; iptables -t nat -S 2>&1
  echo "--- iptables filter ---"; iptables -S 2>&1
} > "$STATE" 2>&1

if [ "$NAT" -eq 1 ]; then
  sysctl -w net.ipv4.ip_forward=1 >/dev/null
  if ! iptables -t nat -C POSTROUTING -o "$WAN" -j MASQUERADE 2>/dev/null; then
    iptables -t nat -A POSTROUTING -o "$WAN" -j MASQUERADE
    NAT_ADDED=1
  fi
  if ! iptables -C FORWARD -i "$WIFI" -o "$WAN" -j ACCEPT 2>/dev/null; then
    iptables -I FORWARD 1 -i "$WIFI" -o "$WAN" -j ACCEPT
    FWD_OUT=1
  fi
  if ! iptables -C FORWARD -i "$WAN" -o "$WIFI" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; then
    iptables -I FORWARD 1 -i "$WAN" -o "$WIFI" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    FWD_IN=1
  fi
fi

tcpdump -i "$WIFI" -n -s 0 -U -w "$PCAP" > "$LOG" 2>&1 &
TCPPID=$!
sleep 2
if ! kill -0 "$TCPPID" 2>/dev/null; then
  echo "tcpdump failed; see $LOG" >&2
  exit 1
fi
date -Is > "$OUT/ready"
echo "capture ready: $PCAP (pid $TCPPID, ${DURATION}s)"
sleep "$DURATION"
