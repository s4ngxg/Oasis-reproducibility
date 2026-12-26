#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat >&2 <<'EOF'
Usage:
  run_native_network_profile_role.sh server ROUTE CAMPAIGN_PREFIX AUTH_DIR
  run_native_network_profile_role.sh client ROUTE CAMPAIGN_PREFIX AUTH_DIR SERVER_IP

Environment:
  NETWORK_PROFILE=loss5|burst5|delay20|jitter20|reorder10
  PROFILE_ENDPOINT=client|server|both (default: client); shaping is egress
  Client egress filters destination port 9300; server egress filters source port 9300.
  NETWORK_INTERFACE=... (optional; inferred for client)
  ROUTE=loopback is local only (127.0.0.1 on interface lo).
  DRY_RUN=1 validates and prints the schedule without shaping or running it.
EOF
  exit 2
}

[[ $# -eq 4 || $# -eq 5 ]] || usage
ROLE=$1
ROUTE=$2
CAMPAIGN_PREFIX=$3
AUTH_DIR=$4
SERVER_IP=${5:-}
PROFILE=${NETWORK_PROFILE:-}
PROFILE_ENDPOINT=${PROFILE_ENDPOINT:-client}
[[ $ROLE == server || $ROLE == client ]] || usage
[[ $ROUTE == eu_to_us || $ROUTE == sg_to_us || $ROUTE == loopback ]] || usage
[[ $CAMPAIGN_PREFIX =~ ^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$ ]] || {
  echo "error: campaign prefix must be 1-128 letters, digits, underscores or hyphens, starting with a letter or digit" >&2
  exit 2
}
[[ -n $PROFILE ]] || { echo "NETWORK_PROFILE is required" >&2; exit 2; }
[[ $PROFILE =~ ^(loss5|burst5|delay20|jitter20|reorder10)$ ]] || usage
[[ $PROFILE_ENDPOINT =~ ^(client|server|both)$ ]] || usage
if [[ $ROLE == client ]]; then
  [[ $# -eq 5 && -n $SERVER_IP ]] || usage
else
  [[ $# -eq 4 ]] || usage
fi
if [[ $ROUTE == loopback ]]; then
  [[ $ROLE == server || $SERVER_IP == 127.0.0.1 ]] || usage
  [[ ${NETWORK_INTERFACE:-lo} == lo ]] || usage
  NETWORK_INTERFACE=lo
fi
[[ -d $AUTH_DIR ]] || {
  echo "error: missing role-specific CURVE credential directory: $AUTH_DIR" >&2
  exit 1
}

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUTPUT_DIR=${OUTPUT_DIR:-"$ROOT/results/cloud/native-network"}
BASE_PORT=${BASE_PORT:-9300}
[[ $BASE_PORT =~ ^[0-9]+$ ]] && ((BASE_PORT >= 1024 && BASE_PORT <= 65535)) || {
  echo "BASE_PORT must be in [1024, 65535]" >&2; exit 2;
}
PARTICIPANTS=${PARTICIPANTS:-8}
PAIRS=${PAIRS:-1}
TRIALS=${TRIALS:-20}
WARMUP=${WARMUP:-5}
MODES=${MODES:-"reference-itemwise,phase-coalesced-itemwise,batch-joint-presigning-itemwise,phase-coalesced-batch-verification,batch-joint-presigning-batch-verification"}
CAMPAIGN_ID="${CAMPAIGN_PREFIX}-${PROFILE}"
RESULT_PATH="$OUTPUT_DIR/${CAMPAIGN_ID}-${ROLE}.json"
OUTCOMES_PATH="${RESULT_PATH%.json}.outcomes.json"
MANIFEST_PATH="$OUTPUT_DIR/${CAMPAIGN_ID}-${ROLE}-manifest.json"
TC_PATH="$OUTPUT_DIR/${CAMPAIGN_ID}-${ROLE}-tc.txt"
ARGS=(
  --role "$ROLE" --route "$ROUTE" --campaign-id "$CAMPAIGN_ID"
  --auth-dir "$AUTH_DIR" --participants "$PARTICIPANTS"
  --concurrent-pairs "$PAIRS" --modes "$MODES" --trials "$TRIALS"
  --warmup "$WARMUP" --base-port "$BASE_PORT"
  --io-timeout-ms "${IO_TIMEOUT_MS:-900000}"
  --process-timeout-seconds "${PROCESS_TIMEOUT_SECONDS:-930}"
  --output "$RESULT_PATH" --record-outcomes
)
if [[ $ROLE == server ]]; then
  if [[ $ROUTE == loopback ]]; then
    ARGS+=(--bind 127.0.0.1)
  else
    ARGS+=(--bind 0.0.0.0)
  fi
else
  ARGS+=(--host "$SERVER_IP")
fi
[[ -z ${NETWORK_INTERFACE:-} ]] || ARGS+=(--network-interface "$NETWORK_INTERFACE")
[[ ${SKIP_BUILD:-0} == 1 ]] && ARGS+=(--skip-build)
[[ -n ${WORKER_COUNT:-} ]] && ARGS+=(--worker-count "$WORKER_COUNT")
[[ -n ${MAX_QUEUE:-} ]] && ARGS+=(--max-queue "$MAX_QUEUE")
if [[ ${DRY_RUN:-0} == 1 ]]; then
  exec python3 "$ROOT/scripts/run_cloud_campaign.py" "${ARGS[@]}" --dry-run
fi
mkdir -p "$OUTPUT_DIR"
exec 9>"$OUTPUT_DIR/.${CAMPAIGN_ID}-${ROLE}.launcher.lock"
if ! flock -n 9; then
  echo "error: network campaign role is already running: $CAMPAIGN_ID-$ROLE" >&2
  exit 1
fi
for existing in "$RESULT_PATH" "$OUTCOMES_PATH" "$MANIFEST_PATH" "$TC_PATH"; do
  if [[ -e $existing || -L $existing ]]; then
    echo "error: evidence already exists; choose a new campaign prefix: $existing" >&2
    exit 1
  fi
done
python3 "$ROOT/scripts/run_cloud_campaign.py" "${ARGS[@]}" \
  --dry-run --validate-auth >/dev/null

NETWORK_INTERFACE=${NETWORK_INTERFACE:-}
if [[ $ROLE == client && -z $NETWORK_INTERFACE ]]; then
  NETWORK_INTERFACE=$(ip route get "$SERVER_IP" | awk '{for (i=1;i<=NF;i++) if ($i=="dev") {print $(i+1); exit}}')
fi
if [[ $ROLE == $PROFILE_ENDPOINT || $PROFILE_ENDPOINT == both ]]; then
  [[ -n $NETWORK_INTERFACE ]] || {
    NETWORK_INTERFACE=$(ip route | awk '$1=="default" {print $5; exit}')
  }
  [[ -n $NETWORK_INTERFACE ]] || {
    echo "cannot determine network interface" >&2
    exit 1
  }
fi

APPLIED=0
PROFILE_DIRECTION=egress
FILTER_DIRECTION=src
if [[ $ROLE == client ]]; then
  FILTER_DIRECTION=dst
fi
cleanup() {
  local status=$?
  if [[ $APPLIED == 1 ]]; then
    if ! PORT="$BASE_PORT" "$ROOT/scripts/cloud_netem_profile.sh" \
      clear "$NETWORK_INTERFACE" "$PROFILE" "$PROFILE_DIRECTION" \
      "$FILTER_DIRECTION" >/dev/null; then
      echo "error: could not clear OASIS network profile on $NETWORK_INTERFACE" >&2
      (( status != 0 )) || exit 1
    fi
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ $ROLE == $PROFILE_ENDPOINT || $PROFILE_ENDPOINT == both ]]; then
  exec 8</proc/self/ns/net
  if ! flock -n 8; then
    echo "error: another OASIS network profile holds this network namespace" >&2
    exit 1
  fi
  PORT="$BASE_PORT" "$ROOT/scripts/cloud_netem_profile.sh" \
    apply "$NETWORK_INTERFACE" "$PROFILE" "$PROFILE_DIRECTION" \
    "$FILTER_DIRECTION" >"$TC_PATH"
  APPLIED=1
fi
CAMPAIGN_STATUS=0
python3 "$ROOT/scripts/run_cloud_campaign.py" "${ARGS[@]}" || CAMPAIGN_STATUS=$?

MANIFEST_ARGS=(
  --result "$RESULT_PATH" --role "$ROLE" --route "$ROUTE"
  --campaign-id "$CAMPAIGN_ID" --profile "$PROFILE"
  --profile-endpoint "$PROFILE_ENDPOINT" --service-port "$BASE_PORT"
  --out "$MANIFEST_PATH" --outcomes "$OUTCOMES_PATH"
  --campaign-exit-code "$CAMPAIGN_STATUS"
)
if [[ $APPLIED == 1 ]]; then
  PORT="$BASE_PORT" "$ROOT/scripts/cloud_netem_profile.sh" \
    observe "$NETWORK_INTERFACE" "$PROFILE" "$PROFILE_DIRECTION" \
    "$FILTER_DIRECTION" >>"$TC_PATH"
  MANIFEST_ARGS+=(--tc-evidence "$TC_PATH")
fi
if [[ -f $OUTCOMES_PATH ]]; then
  if ! python3 "$ROOT/scripts/write_native_network_manifest.py" "${MANIFEST_ARGS[@]}"; then
    (( CAMPAIGN_STATUS != 0 )) && exit "$CAMPAIGN_STATUS"
    exit 1
  fi
elif (( CAMPAIGN_STATUS == 0 )); then
  echo "campaign completed without recorded outcomes" >&2
  exit 1
fi
if (( CAMPAIGN_STATUS != 0 )); then
  exit "$CAMPAIGN_STATUS"
fi
echo "native_network_profile_complete=$ROLE profile=$PROFILE"
