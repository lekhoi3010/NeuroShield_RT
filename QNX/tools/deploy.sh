#!/usr/bin/env bash
set -euo pipefail
tools="$(dirname -- "$(realpath -- "${BASH_SOURCE[0]}")")"
python3 "$tools/stationary-baseline.py" --check-build
exec python3 "$tools/dev.py" deploy "$@"
