#pragma once
#include "cross_os_protocol.hpp"
#include "safety.hpp"
#include <cstdint>
#include <optional>
#include <string>

namespace neuroshield::qnx {
// Linked only by the dedicated simulation binary; never a global mode switch.
class SimulationLease {
public:
    using Clock = std::uint64_t (*)();
    static std::uint64_t monotonic_ns();
    static std::uint64_t realtime_ns();
    static bool issue(const char *path, const wire::Key &key, const std::string &session,
                      const std::string &peer, unsigned port, const std::string &nonce,
                      Clock wall = realtime_ns);
    static std::optional<SimulationLease> consume(const char *path, const wire::Key &key,
                                                  const std::string &session,
                                                  const std::string &peer, unsigned port,
                                                  Clock mono = monotonic_ns,
                                                  Clock wall = realtime_ns);
    bool start();
    Fault check(double linear, double angular);
    void close() {
        closed_ = true;
    }
    SimulationLease(const SimulationLease &) = delete;
    SimulationLease &operator=(const SimulationLease &) = delete;
    SimulationLease(SimulationLease &&other) noexcept
        : mono_(other.mono_), wall_(other.wall_), issued_(other.issued_), start_(other.start_),
          started_(other.started_), closed_(other.closed_) {
        other.close();
    }

private:
    SimulationLease(Clock mono, Clock wall, std::uint64_t issued)
        : mono_(mono), wall_(wall), issued_(issued) {
    }
    Clock mono_, wall_;
    std::uint64_t issued_, start_ = 0;
    bool started_ = false, closed_ = false;
};
} // namespace neuroshield::qnx
