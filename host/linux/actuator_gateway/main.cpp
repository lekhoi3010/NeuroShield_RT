#include "safety.hpp"
#include <charconv>
#include <cerrno>
#include <csignal>
#include <cstdlib>
#include <fcntl.h>
#include <iomanip>
#include <iostream>
#include <limits>
#include <poll.h>
#include <sstream>
#include <string>
#include <time.h>
#include <unistd.h>
#include <vector>
using namespace neuroshield;
namespace {
// Linux-only adapter. CLOCK_MONOTONIC is shared with Python monotonic_ns on
// this same host; the wire clock is not portable across hosts or clock domains.
std::uint64_t clock_ns() {
    timespec ts{};
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        std::exit(3);
    return static_cast<std::uint64_t>(ts.tv_sec) * 1000000000ULL + ts.tv_nsec;
}
bool integer(const std::string &s, std::uint64_t &v) {
    auto r = std::from_chars(s.data(), s.data() + s.size(), v);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size();
}
bool number(const std::string &s, double &v) {
    auto r = std::from_chars(s.data(), s.data() + s.size(), v, std::chars_format::general);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size();
}
Output packet(SafetyCore &core, const std::string &line, std::uint64_t now, bool trusted_control) {
    for (unsigned char ch : line)
        if (ch < 32 || ch > 126)
            return core.stop(Fault::Malformed);
    std::istringstream in(line);
    std::vector<std::string> f;
    std::string token;
    while (in >> token) {
        if (f.size() == 7)
            return core.stop(Fault::Malformed);
        f.push_back(token);
    }
    if (f.size() == 1 && f[0] == "STOP")
        return core.stop(Fault::Latched);
    if (!trusted_control && f.size() == 1 && f[0] == "TICK")
        return core.tick(now);
    const bool recovery = !f.empty() && f[0] == "RECOVER";
    if (recovery != trusted_control || f.size() != (recovery ? 7u : 5u) ||
        (!recovery && f[0] != "CMD"))
        return core.stop(Fault::Malformed);
    std::uint64_t version = 0, seq = 0;
    double v = 0, w = 0;
    if (!integer(f[1], version) || version > UINT32_MAX || !integer(f[2], seq) ||
        !number(f[3], v) || !number(f[4], w))
        return core.stop(Fault::Malformed);
    RobotCommand c{static_cast<std::uint32_t>(version), seq, now, v, w};
    if (recovery) {
        if ((f[5] != "0" && f[5] != "1") || (f[6] != "0" && f[6] != "1"))
            return core.stop(Fault::Malformed);
        return core.recover(c, now, f[5] == "1", f[6] == "1");
    }
    return core.evaluate(c, now);
}
struct Input {
    std::string buffer;
    bool oversized = false;
};
} // namespace
int main() {
    const char *env = std::getenv("NEUROSHIELD_SESSION");
    const std::string session = env ? env : "";
    if (session.size() != 32 ||
        session.find_first_not_of("0123456789abcdef") != std::string::npos) {
        std::cerr << "Missing valid supervisor session\n";
        return 3;
    }
    int control = -1;
    if (const char *value = std::getenv("NEUROSHIELD_CONTROL_FD")) {
        std::uint64_t fd = 0;
        if (!integer(value, fd) ||
            fd > static_cast<std::uint64_t>(std::numeric_limits<int>::max()) || fd < 3)
            return 3;
        control = static_cast<int>(fd);
    }
    const int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK) < 0)
        return 3;
    std::signal(SIGPIPE, SIG_IGN);
    SafetyCore core(clock_ns() / 1000000);
    std::uint64_t publication = 0;
    // No userspace output backlog or retries. Every record is <= PIPE_BUF and is
    // atomically written to this local pipe. Backpressure terminates fail-closed;
    // the independent downstream watchdog handles the missing final stop record.
    auto emit = [&](Output o, std::uint64_t generated) {
        if (publication == UINT64_MAX)
            return false;
        std::ostringstream out;
        out << std::setprecision(17) << "{\"version\":2,\"session\":\"" << session
            << "\",\"publication\":" << ++publication << ",\"generated_ns\":" << generated
            << ",\"sequence\":" << o.sequence << ",\"state\":\""
            << (o.state == State::Ready ? "ready" : "stopped") << "\",\"fault\":\""
            << fault_name(o.fault) << "\",\"linear\":" << o.linear << ",\"angular\":" << o.angular
            << "}\n";
        const auto line = out.str();
        if (line.size() > 1024)
            return false;
        return write(STDOUT_FILENO, line.data(), line.size()) == static_cast<ssize_t>(line.size());
    };
    Input inputs[2];
    while (true) {
        pollfd fds[2] = {{STDIN_FILENO, POLLIN, 0}, {control, POLLIN, 0}};
        int status = poll(fds, 2, 20);
        if (status < 0) {
            if (errno == EINTR)
                continue;
            return 3;
        }
        for (int index = 0; index < 2; ++index) {
            if (!(fds[index].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)))
                continue;
            char data[256];
            auto n = read(fds[index].fd, data, sizeof(data));
            if (n <= 0) {
                if (n < 0 && errno == EINTR)
                    continue;
                if (index == 1) {
                    control = -1;
                    continue;
                }
                const auto stamp = clock_ns();
                return emit(core.stop(Fault::Timeout), stamp) ? 0 : 2;
            }
            auto &input = inputs[index];
            for (ssize_t i = 0; i < n; ++i) {
                const char ch = data[i];
                if (ch == '\n') {
                    if (!input.oversized) {
                        const auto stamp = clock_ns();
                        if (!emit(packet(core, input.buffer, stamp / 1000000, index == 1), stamp)) {
                            core.stop(Fault::Malformed);
                            return 2;
                        }
                    }
                    input.buffer.clear();
                    input.oversized = false;
                } else if (!input.oversized) {
                    if (input.buffer.size() == 256) {
                        input.buffer.clear();
                        input.oversized = true;
                        const auto stamp = clock_ns();
                        if (!emit(core.stop(Fault::Malformed), stamp))
                            return 2;
                    } else
                        input.buffer.push_back(ch);
                }
            }
        }
        const auto stamp = clock_ns();
        if (!emit(core.tick(stamp / 1000000), stamp)) {
            core.stop(Fault::Malformed);
            return 2;
        }
    }
}
