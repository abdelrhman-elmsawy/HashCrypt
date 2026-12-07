#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$ROOT_DIR"

BACKEND="python"
if [[ $# -ge 1 ]]; then BACKEND="$1"; fi
case "$BACKEND" in python|rust|both) ;; *) echo "Usage: bash setup.sh [python|rust|both]" >&2; exit 2 ;; esac

if [[ "$BACKEND" == "python" || "$BACKEND" == "both" ]]; then
  PYTHON_BIN="$(command -v python3 || command -v python || true)"
  if [[ -z "$PYTHON_BIN" ]]; then echo "Python 3.9 or newer is required." >&2; exit 1; fi
  "$PYTHON_BIN" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)' || {
    echo "Python 3.9 or newer is required." >&2; exit 1;
  }
  "$PYTHON_BIN" -m venv .venv
  .venv/bin/python -m pip install --upgrade pip
  .venv/bin/python -m pip install -e ".[web,secure,server,adaptive]"
  echo "Python backend ready: .venv/bin/hashcrypt"
fi

if [[ "$BACKEND" == "rust" || "$BACKEND" == "both" ]]; then
  command -v cargo >/dev/null 2>&1 || { echo "Rust stable toolchain (cargo) is required." >&2; exit 1; }
  cargo build --release --manifest-path rust/Cargo.toml
  echo "Rust backend ready: rust/target/release/hashcrypt-rs"
fi
echo "Setup completed for backend: $BACKEND"
