// Exercise the real runtime with deterministic time and captured datagrams.
// No sockets, process lifecycle operations, key files, or guest are used.
#define main cross_os_transport_entry
#include "../runtime/cross_os_runtime.cpp"
#undef main
#include <vector>
#include <stdexcept>

namespace {
std::uint64_t test_time = 1000000000ULL;
std::vector<std::string> sent;
std::uint64_t test_clock() {
    return test_time;
}
ssize_t capture(int, const void *data, size_t size, int) {
    sent.emplace_back(static_cast<const char *>(data), size);
    return static_cast<ssize_t>(size);
}
void require(bool value) {
    if (!value)
        throw std::runtime_error("startup regression failed");
}
const std::string session(32, 'a'), token(32, '1');
wire::Key fixture_key() {
    wire::Key k{};
    k[0] = 1;
    return k;
}
std::vector<std::string> last(const wire::Key &key) {
    require(!sent.empty());
    std::string_view canonical;
    require(wire::verify(sent.back(), key, canonical));
    std::array<std::string_view, 12> views{};
    std::size_t count = 0;
    require(wire::split(canonical, views, count));
    std::vector<std::string> result;
    for (std::size_t i = 0; i < count; ++i)
        result.emplace_back(views[i]);
    if (result[1] == "OUT")
        require(result[9] == "0" && result[10] == "0");
    return result;
}
void pull(Runtime &r, const wire::Key &key, unsigned sequence = 1) {
    require(r.handle(
        wire::sign("NSR/1 PULL " + session + " " + std::to_string(sequence) + " " + token, key)));
}
void stationary(Runtime &r, const wire::Key &key) {
    pull(r, key);
    const auto ch = last(key);
    require(ch[1] == "CHAL");
    require(r.handle(wire::sign(
        "NSR/1 CMD " + session + " 1 " + token + " " + ch[5] + " " + ch[6] + " 1 1 0 0", key)));
    const auto out = last(key);
    require(out[1] == "OUT" && out[7] == "ready" && out[8] == "None");
}
} // namespace
int main() {
    try {
        const auto key = fixture_key();
        { // Startup can exceed the operational 250 ms without emitting output.
            Runtime r(-1, session, key, test_clock, capture);
            for (unsigned i = 0; i < 8; ++i) {
                require(r.tick());
                require(last(key)[1] == "READY");
                test_time += 50000000ULL;
            }
            stationary(r, key); // first exchange immediately after readiness
            test_time += 250000000ULL;
            require(r.tick());
            pull(r, key, 2);
            require(last(key)[8] == "Timeout"); // original operational watchdog
        }
        { // Exact initialization deadline latches; same instance cannot recover.
            Runtime r(-1, session, key, test_clock, capture);
            test_time += kInitializationNs;
            require(r.tick());
            pull(r, key);
            require(last(key)[8] == "Timeout");
            pull(r, key, 2);
            require(last(key)[8] == "Timeout");
        }
        { // Fresh owner-controlled instance/session can initialize after failure.
            auto fresh = key;
            fresh[1] = 2;
            const std::string fresh_session(32, 'b');
            Runtime r(-1, fresh_session, fresh, test_clock, capture);
            require(r.tick());
            require(last(fresh)[1] == "READY");
            require(r.handle(wire::sign("NSR/1 PULL " + fresh_session + " 1 " + token, fresh)));
            const auto ch = last(fresh);
            require(ch[1] == "CHAL");
            require(r.handle(wire::sign("NSR/1 CMD " + fresh_session + " 1 " + token + " " + ch[5] +
                                            " " + ch[6] + " 1 1 0 0",
                                        fresh)));
            require(last(fresh)[7] == "ready");
        }
        { // First CMD must be stationary; nonzero never becomes operational.
            Runtime r(-1, session, key, test_clock, capture);
            pull(r, key);
            auto ch = last(key);
            require(r.handle(wire::sign("NSR/1 CMD " + session + " 1 " + token + " " + ch[5] + " " +
                                            ch[6] + " 1 1 0.01 0",
                                        key)));
            require(last(key)[8] == "Recovery");
        }
        { // Initialization does not relax challenge freshness.
            Runtime r(-1, session, key, test_clock, capture);
            pull(r, key);
            test_time += kChallengeNs;
            require(r.tick());
            require(last(key)[8] == "Timeout");
        }
        { // Expiry is enforced on incoming traffic even without an intervening tick.
            Runtime r(-1, session, key, test_clock, capture);
            test_time += kInitializationNs;
            pull(r, key);
            require(last(key)[8] == "Timeout");
        }
        for (unsigned fault = 0; fault < 4; ++fault) {
            Runtime r(-1, session, key, test_clock, capture);
            auto packet = wire::sign("NSR/1 PULL " + session + " 1 " + token, key);
            if (fault == 0)
                packet.back() = packet.back() == '0' ? '1' : '0';
            if (fault == 1)
                packet = wire::sign("NSR/1 PULL " + std::string(32, 'f') + " 1 " + token, key);
            if (fault == 2)
                packet = wire::sign("NSR/1 PULL", key);
            if (fault == 3) {
                pull(r, key);
                require(last(key)[1] == "CHAL");
            } // duplicate query
            require(r.handle(packet));
            pull(r, key, 2);
            require(last(key)[7] == "stopped");
        }
        std::puts(
            "PASS startup delay, zero inhibition, initialization expiry, stationary handshake, operational watchdog, fresh-instance recovery, HMAC/session/malformed/duplicate rejection");
    } catch (const std::exception &ex) {
        std::fprintf(stderr, "%s\n", ex.what());
        return 1;
    }
}
