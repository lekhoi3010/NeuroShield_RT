#!/bin/sh
# Prepared target runner. Must be transferred with the built executables.
# This runner has NOT been executed on QNX until target evidence says otherwise.
set -u
if [ "$(uname -s)" != QNX ]; then
    echo 'BLOCKED: this runner requires a real QNX guest' >&2
    exit 3
fi
case "$(uname -r)" in
    8.0*) ;;
    *)
        echo 'BLOCKED: expected QNX OS 8.0' >&2
        exit 3
        ;;
esac
cd "${1:?provide deployed executable directory}" || exit 3
uname -a
passed=0
failed=0
run() {
    "$@"
    result=$?
    printf 'EXIT=%s COMMAND=' "$result"
    printf '%s ' "$@"
    printf '\n'
    if [ "$result" -eq 0 ]; then
        passed=$((passed+1))
    else
        failed=$((failed+1))
    fi
}
run ./qnx_hello_c
run ./qnx_hello_cpp
for name in valid linear angular accel angular_accel nan inf duplicate outdated timeout latch bad_recovery recovery version clock stale initial config boundary; do
    run ./canonical/core_tests "$name"
done
for name in delayed_linear delayed_angular irregular receipt_bound equal_unchanged equal_linear equal_angular regressing_now regressing_receipt future_receipt rapid_linear rapid_angular ticks recovery_baseline negative_limits configuration_matrix; do
    run ./canonical/timing_tests "$name"
done
run ./qnx_adapter_tests
run ./qnx_motion_gate_probe
run ./qnx_crossos_protocol_tests
run ./qnx_crossos_runtime_smoke ./neuroshield_qnx_transport
printf 'QNX_TARGET_TESTS_PASS=%s FAIL=%s\n' "$passed" "$failed"
[ "$failed" -eq 0 ]
