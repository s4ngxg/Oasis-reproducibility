#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PARENT=$(dirname "$ROOT")
BASE=$(basename "$ROOT")
OUTPUT=${1:-"$PARENT/oasis-reproducibility-artifact-complete.tar.gz"}
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-0}

if [[ ! $SOURCE_DATE_EPOCH =~ ^[0-9]+$ ]]; then
  echo "error: SOURCE_DATE_EPOCH must be a nonnegative integer" >&2
  exit 1
fi

case "$OUTPUT" in
  /*) ;;
  *) OUTPUT="$PWD/$OUTPUT" ;;
esac

OUTPUT=$(realpath -m -- "$OUTPUT")
case "$OUTPUT" in
  "$ROOT"|"$ROOT"/*)
    echo "error: complete archive must be outside the repository" >&2
    exit 1 ;;
esac

for manifest in \
  "$ROOT/SOURCE_SHA256SUMS.txt" \
  "$ROOT/results/cloud-evidence/SHA256SUMS.txt" \
  "$ROOT/results/paper-assets/SHA256SUMS.txt"
do
  if [[ ! -f "$manifest" ]]; then
    echo "error: missing checksum manifest $manifest" >&2
    exit 1
  fi
done

(cd "$ROOT" && sha256sum -c SOURCE_SHA256SUMS.txt >/dev/null)
(cd "$ROOT/results/cloud-evidence" && sha256sum -c SHA256SUMS.txt >/dev/null)
(cd "$ROOT/results/paper-assets" && sha256sum -c SHA256SUMS.txt >/dev/null)

mkdir -p "$(dirname "$OUTPUT")"
TEMPORARY=$(mktemp "$OUTPUT.tmp.XXXXXXXX")
trap 'rm -f -- "$TEMPORARY"' EXIT

tar \
  --exclude="$BASE/.git" \
  --exclude="$BASE/.deps" \
  --exclude="$BASE/auth" \
  --exclude="$BASE/tls" \
  --exclude='phase-journal' \
  --exclude='completion-journal' \
  --exclude='replay-journal' \
  --exclude='*.phase' --exclude='*.phase.pending' \
  --exclude='*.journal' --exclude='*.journal.pending' \
  --exclude='*.secret' --exclude='*.secret.pending' \
  --exclude='*.done' --exclude='*.done.pending' \
  --exclude='*.journal.tmp.*' --exclude='*.done.tmp.*' \
  --exclude="$BASE/vendor/paraswap/two-party computation/.local-deps" \
  --exclude="$BASE/vendor/paraswap/two-party computation/build-*" \
  --exclude="$BASE/vendor/paraswap/two-party computation/bin" \
  --exclude="$BASE/vendor/oasis-linear/build" \
  --exclude="$BASE/vendor/oasis-linear/bin" \
  --exclude='__pycache__' \
  --exclude='node_modules' \
  --exclude='*.pyc' \
  --exclude="$BASE/results/**.log" \
  --exclude="$BASE/results/**.pid" \
  --exclude="$BASE/results/**.phase" \
  --exclude="$BASE/results/**.phase.pending" \
  --sort=name \
  --mtime="@$SOURCE_DATE_EPOCH" \
  --owner=0 --group=0 --numeric-owner \
  -czf "$TEMPORARY" -C "$PARENT" "$BASE"

if tar -tzf "$TEMPORARY" | grep -E '\.(pem|crt|log|pid|pyc|secret|journal|phase|done)(\.pending)?$|\.(journal|done)\.tmp\.|/(replay-journal|phase-journal|completion-journal)(/|$)' >/dev/null; then
  echo "error: complete archive contains forbidden runtime or credential files" >&2
  exit 1
fi

UNEXPECTED_KEYS=$(tar -tzf "$TEMPORARY" | grep -E '\.key$' | grep -Ev \
  "^$BASE/vendor/paraswap/two-party computation/keys/(alice|bob|tumbler)\.key$" || true)
if [[ -n $UNEXPECTED_KEYS ]]; then
  echo "error: complete archive contains non-fixture key material:" >&2
  printf '%s\n' "$UNEXPECTED_KEYS" >&2
  exit 1
fi

mv "$TEMPORARY" "$OUTPUT"
(cd "$(dirname "$OUTPUT")" && sha256sum "$(basename "$OUTPUT")" > "$(basename "$OUTPUT").sha256")
echo "wrote=$OUTPUT"
echo "wrote=$OUTPUT.sha256"
