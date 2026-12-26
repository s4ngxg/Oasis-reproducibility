#!/usr/bin/env bash
set -euo pipefail

# Apply a documented one-way egress qdisc profile to the benchmark service port.
# Run this independently on the initiator and responder when both directions
# are required; the campaign manifest records the endpoint/scope labels.

if [[ $# -lt 3 || $# -gt 5 ]]; then
  echo "Usage: $0 apply|clear|observe DEVICE PROFILE [egress] [src|dst]" >&2
  echo "Profiles: loss5, burst5, delay20, jitter20, reorder10" >&2
  exit 2
fi

ACTION="$1"
DEVICE="$2"
PROFILE="$3"
DIRECTION="${4:-egress}"
FILTER_DIRECTION="${5:-src}"
PORT="${PORT:-9300}"
TC=(tc)
if (( EUID != 0 )); then
  TC=(sudo -n tc)
fi

[[ "$DEVICE" =~ ^[[:alnum:]_.:-]+$ ]] || {
  echo "invalid device: $DEVICE" >&2
  exit 2
}
[[ "$PORT" =~ ^[0-9]+$ ]] && ((PORT >= 1024 && PORT <= 65535)) || {
  echo "invalid port: $PORT" >&2
  exit 2
}
[[ "$DIRECTION" == egress ]] || {
  echo "only root-qdisc egress shaping is supported; ingress requires IFB" >&2
  exit 2
}
[[ "$FILTER_DIRECTION" == src || "$FILTER_DIRECTION" == dst ]] || {
  echo "filter direction must be src or dst" >&2
  exit 2
}

case "$ACTION" in apply|observe|clear) ;; *) exit 2 ;; esac
case "$PROFILE" in
  loss5) NETEM=(loss random 5%) ;;
  burst5) NETEM=(loss random 5% 25%) ;;
  delay20) NETEM=(delay 20ms) ;;
  jitter20) NETEM=(delay 20ms 10ms distribution normal) ;;
  reorder10) NETEM=(delay 20ms 10ms distribution normal reorder 10% 50%) ;;
  *) echo "unknown profile: $PROFILE" >&2; exit 2 ;;
esac

# Reuse the role launcher's lease when held, or take it for a standalone action.
if [[ ! /proc/self/fd/8 -ef /proc/self/ns/net ]]; then
  exec 8</proc/self/ns/net
fi
if ! flock -n 8; then
  echo "error: another OASIS network profile holds this network namespace" >&2
  exit 1
fi

snapshot() {
  tc -j -s qdisc show dev "$DEVICE"
  tc -j filter show dev "$DEVICE" parent 1:
}

observe() {
  printf 'oasis_netem_profile=%s device=%s profile=%s direction=%s filter=%s service_port=%s tc_format=json-v2\n' \
    "$ACTION" "$DEVICE" "$PROFILE" "$DIRECTION" "$FILTER_DIRECTION" "$PORT"
  snapshot
}
if [[ "$ACTION" == "observe" ]]; then
  observe
  exit 0
fi

remove_root() {
  "${TC[@]}" qdisc del dev "$DEVICE" root handle 1: prio
}

if [[ "$ACTION" == "clear" ]]; then
  active=$(tc -j qdisc show dev "$DEVICE" | python3 -c '
import json, sys
print("yes" if any(q.get("root") is True and q["handle"] == "1:"
                   for q in json.load(sys.stdin)) else "no")
')
  [[ $active == yes ]] || exit 0
  if ! snapshot | python3 -c '
import sys
sys.path.insert(0, sys.argv[1])
from write_native_network_manifest import validate_tc_snapshot
try:
    validate_tc_snapshot(sys.stdin.read().splitlines(), sys.argv[2], sys.argv[3], int(sys.argv[4]))
except ValueError as error:
    sys.exit(f"refusing to clear an unexpected qdisc: {error}")
' "$(dirname "${BASH_SOURCE[0]}")" "$PROFILE" "$FILTER_DIRECTION" "$PORT"; then
    exit 1
  fi
  remove_root
  exit 0
fi

# "add" can replace the implicit kernel default but refuses an explicit root.
tc -j qdisc show dev "$DEVICE" | python3 -c '
import json, sys
queues = json.load(sys.stdin)
if (sum(q.get("root") is True for q in queues) != 1
        or any(q["handle"] != "0:" for q in queues)):
    sys.exit("refusing to shape an interface with an explicitly configured qdisc")
'
# Route unmatched traffic to an unimpaired band regardless of its TOS.
"${TC[@]}" qdisc add dev "$DEVICE" root handle 1: prio bands 3 \
  priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
trap 'remove_root || echo "error: could not roll back partial OASIS qdisc" >&2' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
"${TC[@]}" qdisc add dev "$DEVICE" parent 1:3 handle 30: netem "${NETEM[@]}"
# Responder egress uses the service source port; client egress uses the
# destination port. Keep unrelated traffic outside the profile.
if [[ "$FILTER_DIRECTION" == src ]]; then
  FILTER=(src_port "$PORT")
else
  FILTER=(dst_port "$PORT")
fi
# Flower has structured JSON output even on iproute2 versions whose u32
# dumps mix text into JSON. Keep the same exact TCP service-port match.
"${TC[@]}" filter add dev "$DEVICE" protocol ip parent 1: \
  prio 3 flower skip_hw ip_proto tcp "${FILTER[@]}" classid 1:3

observe
trap - EXIT INT TERM
