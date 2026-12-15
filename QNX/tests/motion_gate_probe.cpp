#include "adapter.hpp"
#include "safety.hpp"
#include <cmath>
#include <cstdio>
#include <string>

using namespace neuroshield;
using namespace neuroshield::qnx;

namespace {
bool require(bool value, const char *label) {
    if (!value)
        std::fprintf(stderr, "FAIL motion gate probe: %s\n", label);
    return value;
}
} // namespace

int main() {
    const std::string session(32, 'a');

    // Same command/timing first goes directly to the canonical core. The
    // 0.01 m/s change over 20 ms is 0.5 m/s², below its 0.8 m/s² limit.
    SafetyCore core(0);
    const auto core_stationary = core.evaluate(RobotCommand{1, 1, 100, 0.0, 0.0}, 100);
    const auto core_candidate = core.evaluate(RobotCommand{1, 2, 120, 0.01, 0.0}, 120);
    if (!require(core_stationary.state == State::Ready && core_stationary.fault == Fault::None,
                 "canonical stationary startup"))
        return 1;
    if (!require(core_candidate.state == State::Ready && core_candidate.fault == Fault::None &&
                     core_candidate.linear == 0.01 && core_candidate.angular == 0.0,
                 "canonical core approves bounded nonzero candidate"))
        return 1;

    // An independent adapter instance receives precisely the same frames and
    // times. Its permanent diagnostic motion gate must inhibit after the core
    // approves, making Acceleration an invalid explanation for this stop.
    Adapter adapter(session, 0);
    const auto adapter_stationary = adapter.command("CMD 1 " + session + " 1 0 0", 100);
    const auto adapter_candidate = adapter.command("CMD 1 " + session + " 2 0.01 0", 120);
    if (!require(adapter_stationary.state == State::Ready &&
                     adapter_stationary.fault == Fault::None,
                 "QNX adapter stationary startup"))
        return 1;
    if (!require(adapter_candidate.state == State::Stopped &&
                     adapter_candidate.fault == Fault::Recovery &&
                     adapter_candidate.linear == 0.0 && adapter_candidate.angular == 0.0,
                 "QNX diagnostic gate inhibits core-approved nonzero candidate"))
        return 1;

    std::puts(
        "PASS core-valid 0.01 m/s candidate; QNX gate returns Recovery/zero; simulator must remain zero");
    return 0;
}
