#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage: capture_native_campaign.sh INTERFACE SERVICE_PORT OUTPUT.pcap [--timing-json FILE] -- COMMAND [ARG...]

Captures only the native campaign TCP service port while COMMAND runs. The
capture is systems evidence and must be analyzed separately from primary
timing JSON.
EOF
  exit 2
}

[[ $# -ge 5 ]] || usage
INTERFACE=$1
SERVICE_PORT=$2
OUTPUT=$3
shift 3
TIMING_JSON=
if [[ ${1:-} == --timing-json ]]; then
  [[ $# -ge 4 ]] || usage
  TIMING_JSON=$2
  shift 2
fi
[[ ${1:-} == -- ]] || usage
shift
[[ $# -gt 0 ]] || usage
[[ $SERVICE_PORT =~ ^[0-9]+$ ]] || usage
(( SERVICE_PORT >= 1 && SERVICE_PORT <= 65535 )) || usage

command -v tcpdump >/dev/null 2>&1 || {
  echo "error: tcpdump is required" >&2
  exit 1
}
PRIVILEGE=()
if (( EUID != 0 )); then
  sudo -n true >/dev/null 2>&1 || {
    echo "error: passwordless sudo is required for packet capture" >&2
    exit 1
  }
  PRIVILEGE=(sudo -n)
fi

mkdir -p "$(dirname "$OUTPUT")"
LOG="${OUTPUT}.tcpdump.log"
for path in "$OUTPUT" "$LOG"; do
  if [[ -e $path || -L $path ]]; then
    echo "error: capture output already exists: $path" >&2
    exit 1
  fi
done

TCPDUMP_PID=
stop_capture() {
  local pid=$TCPDUMP_PID
  TCPDUMP_PID=
  if ! kill -0 "$pid" 2>/dev/null; then
    wait "$pid" || true
    echo "error: tcpdump stopped before capture was finalized; see $LOG" >&2
    return 1
  fi
  if (( EUID == 0 )); then
    kill -INT "$pid"
  else
    "${PRIVILEGE[@]}" kill -INT "$pid"
  fi
  wait "$pid"
}

cleanup() {
  if [[ -n $TCPDUMP_PID ]]; then
    stop_capture || true
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# Keep output ownership with the caller, even when tcpdump drops privileges.
(
  set -o noclobber
  export LC_ALL=C
  exec "${PRIVILEGE[@]}" tcpdump -i "$INTERFACE" -n -s 0 --immediate-mode -U \
    -w - "tcp port $SERVICE_PORT" >"$OUTPUT" 2>"$LOG"
) &
TCPDUMP_PID=$!
for ((attempt=0; attempt<50; attempt++)); do
  grep -Eq '^(tcpdump: )?listening on ' "$LOG" 2>/dev/null && break
  kill -0 "$TCPDUMP_PID" 2>/dev/null || break
  sleep 0.1
done
if ! grep -Eq '^(tcpdump: )?listening on ' "$LOG" 2>/dev/null ||
    ! kill -0 "$TCPDUMP_PID" 2>/dev/null; then
  echo "error: tcpdump is not listening; see $LOG" >&2
  exit 1
fi

"$@"
stop_capture

[[ -s $OUTPUT ]] || {
  echo "error: packet capture is empty: $OUTPUT" >&2
  exit 1
}
if [[ -n $TIMING_JSON ]]; then
  python3 "$(dirname "${BASH_SOURCE[0]}")/write_native_pcap_manifest.py" \
    "$OUTPUT" "$TIMING_JSON" "$INTERFACE" "$SERVICE_PORT"
fi
printf 'pcap=%s\n' "$OUTPUT"
