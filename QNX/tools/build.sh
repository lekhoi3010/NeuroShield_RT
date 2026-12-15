#!/usr/bin/env bash
set -euo pipefail
qnx_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
repo_dir="$(dirname -- "$qnx_dir")"
build_dir="$(realpath -m -- "${1:-${NEUROSHIELD_QNX_BUILD_DIR:-$HOME/.cache/neuroshield-build/qnx-current}}")"
case "$build_dir/" in
  "$repo_dir/"*)
    echo "Build directory must be outside the source tree" >&2
    exit 2
    ;;
esac
mkdir -p "$build_dir/logs"
build_log="$build_dir/logs/build-$(date -u +%Y%m%dT%H%M%S)-$$.log"
exec > >(tee "$build_log") 2>&1
source_snapshot="${build_log%.log}.sources.json"
python3 "$qnx_dir/tools/stationary-baseline.py" --source-snapshot > "$source_snapshot"
echo "Build/logs: $build_dir / $build_log"
sdk_dir="${QNX_SDP_ROOT:-$HOME/qnx800}"
source "$sdk_dir/qnxsdp-env.sh"
qcc -V
cmake -S "$qnx_dir" -B "$build_dir" \
  -DCMAKE_TOOLCHAIN_FILE="$qnx_dir/platform/qnx-x86_64.cmake" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build "$build_dir" --parallel 2
# Deliberately do not invoke CTest on cross-compiled executables.

python3 "$qnx_dir/tools/stationary-baseline.py" --build-dir "$build_dir" --record-build "$source_snapshot"
