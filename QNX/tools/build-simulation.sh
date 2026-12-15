#!/usr/bin/env bash
# Builds a separate, dormant simulation artifact. Never deploys or runs it.
set -euo pipefail
qnx_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
build_dir="${NEUROSHIELD_SIM_BUILD_DIR:-$HOME/.cache/neuroshield-build/phase2b/qnx}"
build_dir="$(realpath -m -- "$build_dir")"
case "$build_dir/" in
  "$HOME/.cache/neuroshield-build/phase2b/"*) ;;
  *)
    echo 'Refusing to overwrite a baseline build; use the phase2b build directory' >&2
    exit 3
    ;;
esac
mkdir -p "$build_dir/logs"
log="$build_dir/logs/prepare-$(date -u +%Y%m%dT%H%M%S)-$$.log"
exec > >(tee "$log") 2>&1
python3 "$qnx_dir/tools/controlled-simulation.py" snapshot > "$log.sources.json"
source "${QNX_SDP_ROOT:-$HOME/qnx800}/qnxsdp-env.sh"
cmake -S "$qnx_dir" -B "$build_dir" -DCMAKE_TOOLCHAIN_FILE="$qnx_dir/platform/qnx-x86_64.cmake" \
  -DCMAKE_BUILD_TYPE=Release -DNEUROSHIELD_BUILD_SIMULATION=ON
cmake --build "$build_dir" --parallel 2
python3 "$qnx_dir/tools/controlled-simulation.py" record --snapshot "$log.sources.json"
