#!/usr/bin/env sh
# OSINT cross-platform launcher for Linux and macOS.
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$SCRIPT_DIR"

PY_BIN=""
if [ -x "$SCRIPT_DIR/.venv/bin/python" ]; then
    PY_BIN="$SCRIPT_DIR/.venv/bin/python"
elif command -v python3 >/dev/null 2>&1; then
    PY_BIN="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
    PY_BIN="$(command -v python)"
else
    echo "Error: Python 3.10+ not found. Install python3 and python3-venv, then retry." >&2
    exit 1
fi

exec "$PY_BIN" "$SCRIPT_DIR/run.py" "$@"
