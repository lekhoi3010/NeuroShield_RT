#!/usr/bin/env fish
set -l tools (path dirname (status filename))
set -l sdk "$HOME/qnx800"
if set -q QNX_SDP_ROOT
    set sdk "$QNX_SDP_ROOT"
end
if not test -f "$sdk/qnxsdp-env.fish"
    echo "BLOCKED: SDK Fish environment missing at $sdk" >&2
    exit 3
end
source "$sdk/qnxsdp-env.fish"; or exit 3
set -l shell_requested 0
if contains -- --shell $argv
    set shell_requested 1
    set -l position (contains --index -- --shell $argv)
    set -e argv[$position]
end
python3 "$tools/dev.py" start $argv; or exit $status
if test -t 0; and not contains -- --foreground $argv
    python3 "$tools/dev.py" login; or exit $status
    cd "$tools/../.."; or exit 3
    exec fish -i
else if test $shell_requested = 1
    echo "BLOCKED: --shell needs an interactive terminal" >&2
    exit 3
end
