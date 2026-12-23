#!/usr/bin/env fish
set -l tools (path dirname (status filename))
python3 "$tools/dev.py" stop $argv
