#!/usr/bin/env bash
# Linux TUN smoke test. Needs root (or CAP_NET_ADMIN) because it creates a
# device, adds policy rules and edits a routing table.
# Usage: sudo bash scripts/tun-smoke.sh ./target/release/skyward-core
set -euo pipefail

BIN="${1:?usage: tun-smoke.sh <path-to-skyward-core>}"
if [[ ! -x "$BIN" ]]; then
  echo "binary not found or not executable: $BIN" >&2
  exit 1
fi
BIN="$(cd "$(dirname "$BIN")" && pwd)/$(basename "$BIN")"
if [[ ! -e /dev/net/tun ]]; then
  echo "/dev/net/tun is unavailable on this host" >&2
  exit 1
fi

TMP="$(mktemp -d)"
IFACE=skyward-tun
CORE_PID=""
cleanup() {
  [[ -n "$CORE_PID" ]] && kill "$CORE_PID" 2>/dev/null || true
  ip link del "$IFACE" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT

cat > "$TMP/config.yaml" <<'YAML'
mixed-port: 18092
external-controller: 127.0.0.1:19092
mode: rule
log-level: info
proxies: []
proxy-groups: []
rules:
  - MATCH,DIRECT
tun:
  enable: true
  interface-name: skyward-tun
  mtu: 1500
  include-interface:
    - lo
  route-address:
    - 0.0.0.0/0
  route-exclude-address:
    - 192.168.0.0/16
YAML

fail() {
  echo "FAIL $1" >&2
  echo "--- core.log ---" >&2
  cat "$TMP/core.log" >&2 || true
  echo "--- ip link ---" >&2
  ip link show "$IFACE" >&2 || true
  echo "--- ip rule ---" >&2
  ip rule >&2 || true
  echo "--- table 2022 ---" >&2
  ip route show table 2022 >&2 || true
  exit 1
}

"$BIN" -c "$TMP/config.yaml" -d "$TMP" > "$TMP/core.log" 2>&1 &
CORE_PID=$!

ready=0
for _ in $(seq 1 60); do
  if ip route show table 2022 2>/dev/null | grep -q "default dev $IFACE"; then
    ready=1
    break
  fi
  if ! kill -0 "$CORE_PID" 2>/dev/null; then
    fail "core exited during TUN startup"
  fi
  sleep 0.25
done
[[ "$ready" == 1 ]] || fail "default route never appeared in table 2022"

ip link show "$IFACE" | grep -q 'state UP\|UP' || fail "device is not up"
ip addr show dev "$IFACE" | grep -q '198.18.0.1/16' || fail "device address missing"
ip route show table 2022 | grep -q "default dev $IFACE" || fail "default route missing from table 2022"
ip rule | grep -q '8990:.*fwmark 0x7e6 lookup main' || fail "bypass rule missing"
ip rule | grep -q '9000:.*iif lo lookup 2022' || fail "capture rule missing"
ip rule | grep -q 'to 192.168.0.0/16 lookup main' || fail "exclude rule missing"

curl -s --max-time 5 http://127.0.0.1:19092/configs | grep -q '"tun":{"enable":true}' \
  && echo "PASS TUN reported by controller" || fail "/configs does not report TUN"
curl -s --max-time 5 -o /dev/null -w '%{http_code}' \
  "http://127.0.0.1:19092/proxies/DIRECT/delay?url=http%3A%2F%2F127.0.0.1%3A1%2F&timeout=300" \
  | grep -q '504' || fail "unreachable delay target should answer 504"

kill -TERM "$CORE_PID"
for _ in $(seq 1 40); do
  kill -0 "$CORE_PID" 2>/dev/null || break
  sleep 0.25
done
kill -0 "$CORE_PID" 2>/dev/null && fail "core ignored SIGTERM"
CORE_PID=""

sleep 0.5
ip link show "$IFACE" >/dev/null 2>&1 && fail "device survived shutdown"
ip rule | grep -q 'lookup 2022' && fail "policy rules survived shutdown"
[[ -z "$(ip route show table 2022)" ]] || fail "table 2022 was not flushed"

echo "ALL TUN CHECKS PASSED"
