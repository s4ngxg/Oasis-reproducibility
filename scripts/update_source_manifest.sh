#!/usr/bin/env bash
set -euo pipefail

# Use the packager's exact file selection, without hashing mutable live files.
ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
exec bash "$ROOT/scripts/package_source_release.sh" --refresh-manifest \
  "${1:-$ROOT/SOURCE_SHA256SUMS.txt}"
