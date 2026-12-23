#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -f "$build/vacuum"; rmdir "$build"' EXIT
c++ -std=c++17 -Wall -Wextra -Werror -I.. ../safety.cpp vacuum.cpp -o "$build/vacuum"
if [ "${1:-}" = --test ]; then
    python3 tests.py "$build/vacuum"
else
    "$build/vacuum" "$@"
fi
