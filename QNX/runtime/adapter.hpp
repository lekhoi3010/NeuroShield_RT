#pragma once
#include "safety.hpp"
#include <string>
#include <string_view>

namespace neuroshield::qnx {
// Default diagnostic gate remains zero-only. Only the separately built simulation
// transport can supply a consumed, session-scoped lease.
class SimulationLease;
class Adapter {
public:
    Adapter(std::string session, std::uint64_t start_ms, SimulationLease *simulation = nullptr,
            bool zero_only = false);
    Output command(std::string_view packet, std::uint64_t now_ms);
    Output control(std::string_view packet, std::uint64_t now_ms);
    Output tick(std::uint64_t now_ms);
    Output stop(Fault fault) {
        return core_.stop(fault);
    }

private:
    Output gate(Output out);
    SimulationLease *simulation_;
    bool zero_only_;
    std::string session_;
    SafetyCore core_;
};
bool valid_session(std::string_view session);
} // namespace neuroshield::qnx
