#!/usr/bin/env bash
set -euo pipefail
script_path="$(realpath -- "${BASH_SOURCE[0]}")"
repo_root="$(dirname -- "$script_path")"
repo_id="$(printf '%s' "$repo_root" | sha256sum)"
repo_id="${repo_id:0:12}"
build_dir="$(realpath -m -- "${NEUROSHIELD_BUILD_DIR:-${TMPDIR:-/tmp}/neuroshield-rt-${repo_id}-linux}")"
case "$build_dir/" in
  "$repo_root/"*)
    printf 'Build directory must be outside the source tree: %s\n' "$build_dir" >&2
    exit 2
    ;;
esac
printf 'NeuroShield RT build directory: %s\n' "$build_dir"
cmake -S "$repo_root" -B "$build_dir" -DCMAKE_BUILD_TYPE=Debug
cmake --build "$build_dir" --parallel 2
ctest --test-dir "$build_dir" --output-on-failure
