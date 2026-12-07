#!/usr/bin/env bash
set -Eeuo pipefail
ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
cd "$ROOT_DIR"
echo "This removes only local build artifacts: .venv, rust/target, build, dist, and hashcrypt.egg-info."
echo "It does NOT remove databases, uploaded inputs, checkpoints, or other HashCrypt user data."
read -r -p 'Type REMOVE BUILD ARTIFACTS to continue: ' CONFIRM
[[ "$CONFIRM" == "REMOVE BUILD ARTIFACTS" ]] || { echo "Cancelled."; exit 0; }
rm -rf -- .venv rust/target build dist hashcrypt.egg-info
echo "Local build artifacts removed. User data was left untouched."
