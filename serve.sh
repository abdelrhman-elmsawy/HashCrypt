#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$ROOT_DIR"
BACKEND="python"
if [[ $# -ge 1 ]]; then BACKEND="$1"; fi
case "$BACKEND" in python|rust|both) ;; *) echo "Usage: bash serve.sh [python|rust|both]" >&2; exit 2 ;; esac

PYTHON_APP=".venv/bin/hashcrypt"
RUST_APP="rust/target/release/hashcrypt-rs"
if [[ "$BACKEND" == "python" || "$BACKEND" == "both" ]]; then
  [[ -x "$PYTHON_APP" ]] || { echo "Python app missing. Run: bash setup.sh python" >&2; exit 1; }
fi
if [[ "$BACKEND" == "rust" || "$BACKEND" == "both" ]]; then
  [[ -x "$RUST_APP" ]] || { echo "Rust app missing. Run: bash setup.sh rust" >&2; exit 1; }
fi

if [[ "$BACKEND" == "python" ]]; then
  exec "$PYTHON_APP" web --host 127.0.0.1 --port 5000
elif [[ "$BACKEND" == "rust" ]]; then
  exec "$RUST_APP" serve --bind 127.0.0.1:5001
else
  "$PYTHON_APP" web --host 127.0.0.1 --port 5000 &
  PYTHON_PID=$!
  cleanup() { kill "$PYTHON_PID" 2>/dev/null || true; wait "$PYTHON_PID" 2>/dev/null || true; }
  trap cleanup EXIT INT TERM
  echo "Python dashboard: http://127.0.0.1:5000"
  echo "Rust API:         http://127.0.0.1:5001"
  "$RUST_APP" serve --bind 127.0.0.1:5001
fi
