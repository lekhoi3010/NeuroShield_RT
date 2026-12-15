#!/usr/bin/env fish
set -l tools (path dirname (status filename))
if test (count $argv) -gt 0; and test "$argv[1]" = --login
    python3 "$tools/dev.py" login $argv[2..-1]
else
    python3 "$tools/dev.py" check $argv
end
