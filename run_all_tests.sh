#!/usr/bin/env bash
# Isolated integration tests. No traffic is sent to the host LAN.
set -euo pipefail
if [[ $EUID -ne 0 ]]; then echo "Run with sudo (network namespaces require root)" >&2; exit 1; fi
repo="$(cd "$(dirname "$0")" && pwd)"
binary="${1:-$repo/bin/go-arpscan}"
binary="$(realpath "$binary")"
test -x "$binary"
tmp="$(mktemp -d)"
a="arp-test-a-$$"
b="arp-test-b-$$"
cleanup(){ ip netns del "$a" 2>/dev/null || true; ip netns del "$b" 2>/dev/null || true; rm -rf "$tmp"; }
trap cleanup EXIT
ip netns add "$a"
ip netns add "$b"
ip link add arptest0 netns "$a" type veth peer name arptest1 netns "$b"
ip -n "$a" link set arptest0 address 02:00:00:00:00:01
ip -n "$b" link set arptest1 address 02:00:00:00:00:02
ip -n "$a" addr add 192.0.2.1/29 dev arptest0
ip -n "$b" addr add 192.0.2.2/29 dev arptest1
ip -n "$b" addr add 192.0.2.3/29 dev arptest1
ip -n "$a" link set arptest0 up
ip -n "$b" link set arptest1 up
printf '02-00-00 (hex) Test Vendor\n' > "$tmp/oui"
printf '02-00-00-00-0 (hex) Test Vendor\n' > "$tmp/iab"
printf '{}\n' > "$tmp/config"
scan(){ timeout 12s ip netns exec "$a" "$binary" --config "$tmp/config" -I arptest0 -r 1 -t 350ms --ouifile "$tmp/oui" --iabfile "$tmp/iab" "$@"; }
for engine in standard fast fast-unpaced fast-rxring; do
  extra=()
  export GOARPSCAN_TPACKET=
  if [[ $engine != standard ]]; then extra+=(--fast); fi
  if [[ $engine == fast-unpaced ]]; then extra+=(-i 0); fi
  if [[ $engine == fast-rxring ]]; then export GOARPSCAN_TPACKET=1; fi
  echo "Testing $engine"
  scan "${extra[@]}" --json 192.0.2.2-192.0.2.4 > "$tmp/results.json"
  python3 - "$tmp/results.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); s=d["summary"]
assert s["devices_found"]==1 and s["responding_ips"]==2 and s["targets"]==3 and s["conflicting_ips"]==0,d
assert {r["ip"] for r in d["results"]}=={"192.0.2.2","192.0.2.3"},d
PY
done
export GOARPSCAN_TPACKET=
scan --json --fast 192.0.2.4 > "$tmp/empty.json"
python3 - "$tmp/empty.json" <<'PY'
import json,sys
d=json.load(open(sys.argv[1])); assert d["summary"]["devices_found"]==0,d
PY
scan -q --fast 192.0.2.2 > "$tmp/quiet" 2> "$tmp/log"
grep -q 'Devices found: 1' "$tmp/log"
test "$(wc -l < "$tmp/quiet")" -eq 1
scan --csv 192.0.2.2 > "$tmp/csv" 2> "$tmp/log"
grep -q 'Devices found: 1' "$tmp/log"
test "$(wc -l < "$tmp/csv")" -eq 2
scan --state-file "$tmp/state.json" 192.0.2.2 192.0.2.3
python3 - "$tmp/state.json" <<'PY'
import json,sys
assert json.load(open(sys.argv[1]))["summary"]["devices_found"]==1
PY
if scan --exclude bad --fast 192.0.2.2; then echo "Invalid exclusion accepted"; exit 1; fi
if scan --fast --scan-timeout 20ms 192.0.2.4; then echo "Expired scan reported success"; exit 1; fi
echo "Integration tests passed."
