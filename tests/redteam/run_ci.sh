#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
PYTHON="${PYTHON:-python}"
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "redteam: Python 3 not found: $PYTHON" >&2
  exit 2
fi
# Git Bash must pass a Windows path to native Windows Python.
if command -v cygpath >/dev/null 2>&1; then
  SCRIPT_DIR="$(cygpath -m "$SCRIPT_DIR")"
fi
exec "$PYTHON" "$SCRIPT_DIR/run_metrics_ci.py" "$@"
