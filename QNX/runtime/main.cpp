// POSIX diagnostic runtime. Remote motion remains permanently inhibited.
#include "adapter.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <fcntl.h>
#include <limits>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
using namespace neuroshield;
namespace {
volatile std::sig_atomic_t running = 1;
void stop_signal(int) {
    running = 0;
}
std::uint64_t now_ns() {
    timespec t{};
    if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0)
        std::exit(3);
    return static_cast<std::uint64_t>(t.tv_sec) * 1000000000ULL + t.tv_nsec;
}
bool nonblocking(int fd) {
    const int flags = fcntl(fd, F_GETFL);
    return flags >= 0 && fcntl(fd, F_SETFL, flags | O_NONBLOCK) == 0;
}
bool integer(const char *text, unsigned &n) {
    const std::string s(text);
    const auto r = std::from_chars(s.data(), s.data() + s.size(), n);
    return r.ec == std::errc{} && r.ptr == s.data() + s.size();
}
bool address(sockaddr_in &out, const char *ip, const char *port) {
    unsigned n = 0;
    if (!integer(port, n) || n == 0 || n > 65535)
        return false;
    out.sin_family = AF_INET;
    out.sin_port = htons(static_cast<unsigned short>(n));
    return inet_pton(AF_INET, ip, &out.sin_addr) == 1;
}
} // namespace
int main(int argc, char **argv) {
    if (argc != 6 || !neuroshield::qnx::valid_session(argv[5])) {
        std::fprintf(
            stderr,
            "usage: neuroshield_qnx_runtime bind_ipv4 bind_port peer_ipv4 peer_port session32hex\n");
        return 3;
    }
    sockaddr_in local{}, peer{};
    if (!address(local, argv[1], argv[2]) || !address(peer, argv[3], argv[4]))
        return 3;
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) ||
        connect(fd, reinterpret_cast<sockaddr *>(&peer), sizeof(peer)) || !nonblocking(fd)) {
        std::perror("UDP setup");
        return 3;
    }
    int control = -1;
    if (const char *text = std::getenv("NEUROSHIELD_CONTROL_FD")) {
        unsigned n = 0;
        if (!integer(text, n) || n < 3 ||
            n > static_cast<unsigned>(std::numeric_limits<int>::max()) ||
            static_cast<int>(n) == fd || !nonblocking(static_cast<int>(n)))
            return 3;
        control = static_cast<int>(n);
    }
    if (!nonblocking(STDERR_FILENO))
        return 3;
    std::signal(SIGINT, stop_signal);
    std::signal(SIGTERM, stop_signal);
    std::signal(SIGPIPE, SIG_IGN);
    const auto start = now_ns();
    neuroshield::qnx::Adapter adapter(argv[5], start / 1000000ULL);
    std::uint64_t publication = 0;
    auto publish = [&](Output out, std::uint64_t stamp) {
        if (publication == UINT64_MAX || out.linear != 0 || out.angular != 0)
            return false;
        char packet[768];
        const int n = std::snprintf(
            packet, sizeof(packet),
            "{\"version\":3,\"kind\":\"diagnostic_only\",\"motion_enabled\":false,"
            "\"session\":\"%s\",\"publication\":%llu,\"qnx_generated_ns\":%llu,"
            "\"sequence\":%llu,\"state\":\"%s\",\"fault\":\"%s\",\"linear\":0,\"angular\":0}\n",
            argv[5], static_cast<unsigned long long>(++publication),
            static_cast<unsigned long long>(stamp), static_cast<unsigned long long>(out.sequence),
            out.state == State::Ready ? "ready" : "stopped", fault_name(out.fault));
        if (n <= 0 || static_cast<std::size_t>(n) >= sizeof(packet))
            return false;
        // No buffering/retry/restamping. A failed send terminates; consumer must time out.
        if (send(fd, packet, static_cast<std::size_t>(n), 0) != n)
            return false;
        // Bounded nonblocking event log; failed logging also terminates fail-closed.
        return write(STDERR_FILENO, packet, static_cast<std::size_t>(n)) == n;
    };
    std::string pending;
    pending.reserve(256);
    while (running) {
        pollfd fds[2] = {{fd, POLLIN, 0}, {control, POLLIN, 0}};
        const int status = poll(fds, 2, 20);
        if (status < 0) {
            if (errno == EINTR)
                continue;
            return 3;
        }
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))
            return 2;
        if (fds[0].revents & POLLIN) {
            char packet[257];
            const auto n = recv(fd, packet, sizeof(packet), 0);
            const auto stamp = now_ns();
            if (n < 0) {
                if (errno != EINTR && errno != EAGAIN)
                    return 2;
            } else if (!publish(
                           adapter.command(std::string_view(packet, static_cast<std::size_t>(n)),
                                           stamp / 1000000ULL),
                           stamp))
                return 2;
        }
        if (fds[1].revents & (POLLIN | POLLHUP | POLLERR | POLLNVAL)) {
            char bytes[257];
            const auto n = read(control, bytes, sizeof(bytes));
            if (n <= 0) {
                if (n < 0 && errno != EINTR && errno != EAGAIN)
                    return 2;
                if (n == 0) {
                    control = -1;
                    pending.clear();
                    adapter.stop(Fault::Recovery);
                }
            } else
                for (ssize_t i = 0; i < n; ++i) {
                    if (bytes[i] == '\n') {
                        const auto stamp = now_ns();
                        if (!publish(adapter.control(pending, stamp / 1000000ULL), stamp))
                            return 2;
                        pending.clear();
                    } else if (pending.size() == 256) {
                        adapter.stop(Fault::Malformed);
                        return 2;
                    } else
                        pending.push_back(bytes[i]);
                }
        }
        const auto stamp = now_ns();
        if (!publish(adapter.tick(stamp / 1000000ULL), stamp))
            return 2;
    }
    const auto stamp = now_ns();
    const bool sent = publish(adapter.stop(Fault::Latched), stamp);
    close(fd);
    return sent ? 0 : 2;
}
