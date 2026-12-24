#!/bin/sh
set -eu
cd "$(dirname "$0")"
build=$(mktemp -d)
trap 'rm -f "$build/vacuum" "$build/frame_tests"; rmdir "$build"' EXIT
c++ -std=c++17 -Wall -Wextra -Werror -I.. ../safety.cpp vacuum.cpp -o "$build/vacuum"
if [ "${1:-}" = --test ]; then
    c++ -std=c++17 -Wall -Wextra -Werror -I.. ../safety.cpp frame_tests.cpp -o "$build/frame_tests"
    python3 tests.py "$build/vacuum" "$build/frame_tests"
else
    "$build/vacuum" "$@"
fi
