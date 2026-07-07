#!/usr/bin/env bash
set -euo pipefail

# Backward-compatible shortcut for the rat_staged profile.
ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
PROFILE="${1:-rat_staged}"
shift || true
exec "$ROOT_DIR/scripts/entrypoints/run_staged_profile.sh" "$PROFILE" "$@"
