// Host captured-frame driver for Phase 3B. No network or guest access.
#define main unused_transport_main
#include "../runtime/cross_os_runtime.cpp"
#undef main
#include <iostream>
#include <sstream>
#include <stdexcept>
namespace {
std::uint64_t stamp = 1000000000ULL;
std::uint64_t test_clock() {
    return stamp;
}
std::uint64_t test_wall() {
    return 100000000000ULL;
}
ssize_t capture_frame(int, const void *bytes, size_t size, int) {
    std::cout.write(static_cast<const char *>(bytes), size);
    std::cout << '\n';
    return static_cast<ssize_t>(size);
}
} // namespace
int main() {
    char directory[] = "/tmp/neuroshield-scenario-XXXXXX";
    if (!mkdtemp(directory))
        return 1;
    const auto path = std::string(directory) + "/approval";
    wire::Key key{};
    key.fill('w');
    const std::string session(32, 'a');
    if (!SimulationLease::issue(path.c_str(), key, session, "127.0.0.1", 1234, std::string(32, 'b'),
                                test_wall))
        return 2;
    auto lease = SimulationLease::consume(path.c_str(), key, session, "127.0.0.1", 1234, test_clock,
                                          test_wall);
    if (!lease)
        return 3;
    Runtime runtime(-1, session, key, test_clock, capture_frame, &*lease);
    std::string line;
    while (std::getline(std::cin, line)) {
        std::istringstream input(line);
        input >> stamp;
        std::string packet;
        std::getline(input, packet);
        bool ok = packet == " TICK" ? runtime.tick() : runtime.handle(packet.substr(1));
        std::cout << (ok ? "END" : "ERROR") << std::endl;
    }
    // consume removes the grant; remove only this private test directory.
    unlink(path.c_str());
    rmdir(directory);
}
