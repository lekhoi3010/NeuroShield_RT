// Captured frames only: no UDP socket or real simulator is created.
#define main simulation_transport_entry
#include "../runtime/cross_os_runtime.cpp"
#undef main
#include <vector>
#include <stdexcept>
namespace {
std::uint64_t stamp = 1000000000ULL, wall = 100000000000ULL;
std::uint64_t clock_value() {
    return stamp;
}
std::uint64_t wall_value() {
    return wall;
}
std::vector<std::string> frames;
ssize_t capture(int, const void *bytes, size_t size, int) {
    frames.emplace_back(static_cast<const char *>(bytes), size);
    return static_cast<ssize_t>(size);
}
void require(bool ok) {
    if (!ok)
        throw std::runtime_error("captured simulation transport assertion failed");
}
const std::string session(32, 'a'), token(32, '1');
std::vector<std::string> fields(const wire::Key &key) {
    std::string_view canonical;
    require(!frames.empty() && wire::verify(frames.back(), key, canonical));
    std::array<std::string_view, 12> views{};
    std::size_t count = 0;
    require(wire::split(canonical, views, count));
    std::vector<std::string> result;
    for (std::size_t i = 0; i < count; ++i)
        result.emplace_back(views[i]);
    return result;
}
std::vector<std::string> exchange(Runtime &runtime, const wire::Key &key, unsigned query,
                                  const std::string &linear) {
    require(runtime.handle(
        wire::sign("NSR/1 PULL " + session + " " + std::to_string(query) + " " + token, key)));
    auto challenge = fields(key);
    require(challenge[1] == "CHAL");
    require(runtime.handle(wire::sign("NSR/1 CMD " + session + " " + std::to_string(query) + " " +
                                          token + " " + challenge[5] + " " + challenge[6] + " " +
                                          std::to_string(query) + " 1 " + linear + " 0",
                                      key)));
    return fields(key);
}
} // namespace
int main() {
    try {
        char directory[] = "simulation-transport-XXXXXX";
        require(mkdtemp(directory) != nullptr);
        const std::string path = std::string(directory) + "/approval";
        wire::Key key{};
        key[0] = 7;
        require(SimulationLease::issue(path.c_str(), key, session, "192.0.2.1", 1234,
                                       std::string(32, 'b'), wall_value));
        auto lease = SimulationLease::consume(path.c_str(), key, session, "192.0.2.1", 1234,
                                              clock_value, wall_value);
        require(lease.has_value());
        Runtime runtime(-1, session, key, clock_value, capture, &*lease);
        auto output = exchange(runtime, key, 1, "0");
        require(output[7] == "ready" && output[9] == "0");
        stamp += 100000000ULL;
        output = exchange(runtime, key, 2, ".05");
        double approved = 0;
        require(wire::parse_finite(output[9], approved) && approved == .05);
        stamp += 100000000ULL;
        output = exchange(runtime, key, 3, ".051");
        require(output[7] == "stopped" && output[8] == "LinearVelocity" && output[9] == "0" &&
                output[10] == "0");
        // A simulator-cap fault cannot recover in the same authenticated session.
        require(runtime.handle(wire::sign("NSR/1 PULL " + session + " 4 " + token, key)));
        output = fields(key);
        require(output[7] == "stopped" && output[9] == "0");
        const auto second = std::string(directory) + "/second";
        require(SimulationLease::issue(second.c_str(), key, session, "192.0.2.1", 1234,
                                       std::string(32, 'c'), wall_value));
        auto duration = SimulationLease::consume(second.c_str(), key, session, "192.0.2.1", 1234,
                                                 clock_value, wall_value);
        require(duration.has_value());
        Runtime bounded(-1, session, key, clock_value, capture, &*duration);
        output = exchange(bounded, key, 1, "0");
        require(output[7] == "ready");
        for (unsigned query = 2; query <= 40; ++query) {
            stamp += query == 2 ? 100000000ULL : 50000000ULL;
            output = exchange(bounded, key, query, ".05");
            if (query < 40)
                require(output[7] == "ready");
            else
                require(output[7] == "stopped" && output[8] == "Timeout" && output[9] == "0");
        }
        // Validation mode consumes the real lease but never opens the nonzero gate.
        const auto third = std::string(directory) + "/zero-only";
        require(SimulationLease::issue(third.c_str(), key, session, "192.0.2.1", 1234,
                                       std::string(32, 'd'), wall_value));
        auto zero = SimulationLease::consume(third.c_str(), key, session, "192.0.2.1", 1234,
                                             clock_value, wall_value);
        require(zero.has_value());
        Runtime diagnostic(-1, session, key, clock_value, capture, &*zero, true);
        output = exchange(diagnostic, key, 1, "0");
        require(output[7] == "ready" && output[9] == "0");
        stamp += 100000000ULL;
        output = exchange(diagnostic, key, 2, ".01");
        require(output[7] == "stopped" && output[8] == "Recovery" && output[9] == "0" &&
                output[10] == "0");
        require(zero->check(0, 0) != Fault::None);
        require(diagnostic.handle(wire::sign("NSR/1 PULL " + session + " 3 " + token, key)));
        output = fields(key);
        require(output[7] == "stopped" && output[9] == "0");
        const auto fourth = std::string(directory) + "/zero-duration";
        require(SimulationLease::issue(fourth.c_str(), key, session, "192.0.2.1", 1234,
                                       std::string(32, 'e'), wall_value));
        auto zd = SimulationLease::consume(fourth.c_str(), key, session, "192.0.2.1", 1234,
                                           clock_value, wall_value);
        require(zd.has_value());
        Runtime zero_duration(-1, session, key, clock_value, capture, &*zd, true);
        for (unsigned query = 1; query <= 41; ++query) {
            if (query > 1)
                stamp += 50000000ULL;
            output = exchange(zero_duration, key, query, "0");
            require(output[9] == "0" && output[10] == "0");
            require(output[7] == (query < 41 ? "ready" : "stopped"));
        }
        require(output[8] == "Timeout");
        std::puts(
            "PASS captured authenticated stationary/CMD/OUT, caps, absolute two-second expiry despite fresh CMD, sticky zero stop");
    } catch (const std::exception &ex) {
        std::fprintf(stderr, "%s\n", ex.what());
        return 1;
    }
}
