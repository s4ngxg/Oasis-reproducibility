#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage:
  run_final_evidence_role.sh server ROUTE PROFILE CAMPAIGN_ID AUTH_DIR
  run_final_evidence_role.sh client ROUTE PROFILE CAMPAIGN_ID AUTH_DIR SERVER_IP

PROFILE is one of: primary, load, load-1024, load-fixed-p, comparator, discontinuity,
discontinuity-allocation, discontinuity-syscall, allocation, syscall, pcap.
For a per-configuration capture, use pcap-k9-reference, pcap-k11-coalesced,
etc. The supported k values are 9, 11, 13, 15 and the configuration suffixes
are reference, coalesced, bjp. Start the same profile on both endpoints.
Set DRY_RUN=1 to print and validate the schedule without starting it.
All profiles use public service port 9300 by default and must run sequentially.
Set BASE_PORT=N only when the deployment requires a different single port.
Set WORKER_COUNT=W to fix the responder pool size (default: responder CPU count).
Set MAX_QUEUE=Q to fix bounded admission capacity (default: full stage load).
EOF
  exit 2
}

[[ $# -eq 5 || $# -eq 6 ]] || usage
ROLE=$1
ROUTE=$2
PROFILE=$3
CAMPAIGN_ID=$4
AUTH_DIR=$5
SERVER_IP=${6:-}

[[ $ROLE == server || $ROLE == client ]] || usage
[[ $ROUTE == eu_to_us || $ROUTE == sg_to_us ]] || usage
[[ $CAMPAIGN_ID =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$ ]] || {
  echo "error: campaign ID must be 1-128 letters, digits, underscores or hyphens, starting with a letter or digit" >&2
  exit 2
}
if [[ $ROLE == client ]]; then
  [[ $# -eq 6 && -n $SERVER_IP ]] || usage
else
  [[ $# -eq 5 ]] || usage
fi
[[ -d $AUTH_DIR ]] || {
  echo "error: missing role-specific CURVE credential directory: $AUTH_DIR" >&2
  exit 1
}

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUTPUT_DIR="$ROOT/results/cloud/final"
mkdir -p "$OUTPUT_DIR"
ulimit -n 65535 2>/dev/null || true

BASE_PORT_OVERRIDE=${BASE_PORT:-}
DEFAULT_SERVICE_PORT=9300
if [[ -n $BASE_PORT_OVERRIDE ]]; then
  [[ $BASE_PORT_OVERRIDE =~ ^[0-9]+$ ]] &&
    (( BASE_PORT_OVERRIDE >= 1024 && BASE_PORT_OVERRIDE <= 65535 )) || {
      echo "error: BASE_PORT must be an integer in [1024, 65535]" >&2
      exit 2
    }
fi

ARGS=(
  --role "$ROLE"
  --route "$ROUTE"
  --auth-dir "$AUTH_DIR"
  --io-timeout-ms 900000
  --process-timeout-seconds 930
)

if [[ $ROLE == server ]]; then
  ARGS+=(--bind 0.0.0.0)
else
  ARGS+=(--host "$SERVER_IP")
fi

CAPTURE=0
case "$PROFILE" in
  primary)
    ARGS+=(
      --record-pedersen-generator
      --participants 3,5,8,16
      --concurrent-pairs 1
      --trials 100
      --warmup 10
    )
    ;;
  load)
    ARGS+=(
      --participants 8,16
      --concurrent-pairs 1,64,128,1024
      --trials 20
      --warmup 5
    )
    ;;
  load-1024)
    ARGS+=(
      --record-pedersen-generator
      --participants 8,16
      --concurrent-pairs 1024
      --trials 20
      --warmup 5
    )
    ;;
  load-fixed-p)
    ARGS+=(
      --participants 3,5,8,16
      --concurrent-pairs 64
      --trials 20
      --warmup 5
    )
    ;;
  comparator)
    ARGS+=(
      --participants 5,6,7,8,16
      --concurrent-pairs 1,64,128,1024
      --modes reference-itemwise,overlapped-independent-itemwise,phase-coalesced-itemwise,batch-joint-presigning-itemwise,phase-coalesced-batch-verification,batch-joint-presigning-batch-verification
      --trials 20
      --warmup 5
    )
    ;;
  discontinuity)
    ARGS+=(
      --participants 3,5,6,7,8,9,12,16
      --concurrent-pairs 1
      --trials 50
      --warmup 10
    )
    ;;
  discontinuity-allocation)
    ARGS+=(
      --participants 3,5,6,7,8,9,12,16
      --concurrent-pairs 1
      --trials 10
      --warmup 2
      --profiling-mode allocation
    )
    ;;
  discontinuity-syscall)
    ARGS+=(
      --participants 3,5,6,7,8,9,12,16
      --concurrent-pairs 1
      --trials 5
      --warmup 1
      --profiling-mode syscall
      --profile-output-dir "$OUTPUT_DIR/${CAMPAIGN_ID}-${ROLE}-syscalls"
    )
    ;;
  allocation)
    ARGS+=(
      --participants 8,16
      --concurrent-pairs 1,128
      --trials 10
      --warmup 2
      --profiling-mode allocation
    )
    ;;
  syscall)
    ARGS+=(
      --participants 8
      --concurrent-pairs 1,128
      --trials 5
      --warmup 1
      --profiling-mode syscall
      --profile-output-dir "$OUTPUT_DIR/${CAMPAIGN_ID}-${ROLE}-syscalls"
    )
    ;;
  pcap)
    CAPTURE=1
    ARGS+=(
      --participants 8
      --concurrent-pairs 1
      --trials 20
      --warmup 5
    )
    ;;
  pcap-k*-*)
    [[ $PROFILE =~ ^pcap-k(9|11|13|15)-(reference|coalesced|bjp)$ ]] || usage
    CAPTURE=1
    ITEMS=${BASH_REMATCH[1]}
    case "${BASH_REMATCH[2]}" in
      reference) MODE=reference-itemwise ;;
      coalesced) MODE=phase-coalesced-batch-verification ;;
      bjp) MODE=batch-joint-presigning-batch-verification ;;
    esac
    CAMPAIGN_ID="${CAMPAIGN_ID}-${PROFILE}"
    [[ ${#CAMPAIGN_ID} -le 128 ]] || {
      echo "error: campaign ID with capture profile exceeds 128 characters" >&2
      exit 2
    }
    ARGS+=(
      --participants "$(( (ITEMS + 1) / 2 ))"
      --concurrent-pairs 1
      --modes "$MODE"
      --trials 20
      --warmup 5
    )
    ;;
  *)
    usage
    ;;
esac

OUTPUT_PATH="$OUTPUT_DIR/${CAMPAIGN_ID}-${ROLE}.json"
ARGS+=(--campaign-id "$CAMPAIGN_ID" --output "$OUTPUT_PATH"
       --base-port "${BASE_PORT_OVERRIDE:-$DEFAULT_SERVICE_PORT}")
if [[ -n ${WORKER_COUNT:-} ]]; then
  ARGS+=(--worker-count "$WORKER_COUNT")
fi
if [[ -n ${MAX_QUEUE:-} ]]; then
  ARGS+=(--max-queue "$MAX_QUEUE")
fi
if [[ -n ${NETWORK_INTERFACE:-} ]]; then
  ARGS+=(--network-interface "$NETWORK_INTERFACE")
fi
if [[ ${SKIP_BUILD:-0} == 1 ]]; then
  ARGS+=(--skip-build)
fi

if [[ ${DRY_RUN:-0} == 1 ]]; then
  ARGS+=(--dry-run)
else
  exec 9>"$OUTPUT_DIR/.${CAMPAIGN_ID}-${ROLE}.launcher.lock"
  if ! flock -n 9; then
    echo "error: campaign role is already running: $CAMPAIGN_ID-$ROLE" >&2
    exit 1
  fi
  if [[ -e $OUTPUT_PATH || -L $OUTPUT_PATH ]]; then
    echo "error: evidence already exists; choose a new campaign ID: $OUTPUT_PATH" >&2
    exit 1
  fi
  python3 "$ROOT/scripts/run_cloud_campaign.py" "${ARGS[@]}" \
    --dry-run --validate-auth >/dev/null
fi

# PCAP is a separate systems-evidence capture and must cover the exact
# campaign process, rather than merely running a workload named "pcap".
if [[ $CAPTURE == 1 && ${DRY_RUN:-0} != 1 ]]; then
  SERVICE_PORT=${BASE_PORT_OVERRIDE:-$DEFAULT_SERVICE_PORT}
  NETWORK_INTERFACE=${NETWORK_INTERFACE:-}
  if [[ -z $NETWORK_INTERFACE ]]; then
    if [[ $ROLE == client ]]; then
      NETWORK_INTERFACE=$(ip route get "$SERVER_IP" | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')
    else
      NETWORK_INTERFACE=$(ip route | awk '$1=="default" {print $5; exit}')
    fi
  fi
  [[ -n $NETWORK_INTERFACE ]] || {
    echo "error: cannot determine capture network interface" >&2
    exit 1
  }
  PCAP_DIR="$ROOT/results/cloud/pcap"
  PCAP_PATH="$PCAP_DIR/${CAMPAIGN_ID}-${ROLE}.pcap"
  mkdir -p "$PCAP_DIR"
  if [[ -e $PCAP_PATH || -L $PCAP_PATH ]]; then
    echo "error: packet capture already exists; choose a new campaign ID: $PCAP_PATH" >&2
    exit 1
  fi
  bash "$ROOT/scripts/capture_native_campaign.sh" \
    "$NETWORK_INTERFACE" "$SERVICE_PORT" "$PCAP_PATH" \
    --timing-json "$OUTPUT_PATH" -- \
    python3 "$ROOT/scripts/run_cloud_campaign.py" "${ARGS[@]}"
else
  exec python3 "$ROOT/scripts/run_cloud_campaign.py" "${ARGS[@]}"
fi
