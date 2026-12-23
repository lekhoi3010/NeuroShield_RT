// Authenticated, fail-closed Linux/QNX UDP exchange. Motion stays inhibited in Adapter.
#include "adapter.hpp"
#ifdef NEUROSHIELD_SIMULATION_ONLY
#include "simulation_policy.hpp"
#endif
#include "cross_os_protocol.hpp"
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <csignal>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <limits>
#include <optional>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

using namespace neuroshield;
using namespace neuroshield::qnx;
namespace {
constexpr std::uint64_t kChallengeNs = 100000000ULL;
constexpr std::uint64_t kQueryNs = 150000000ULL;
constexpr std::uint64_t kInitializationNs = 5000000000ULL;
constexpr std::uint64_t kReadyIntervalNs = 50000000ULL;
volatile sig_atomic_t running = 1;
void stop_signal(int) {
    running = 0;
}

std::uint64_t now_ns() {
    timespec t{};
    if (clock_gettime(CLOCK_MONOTONIC, &t) || t.tv_sec < 0)
        std::exit(3);
    return static_cast<std::uint64_t>(t.tv_sec) * 1000000000ULL +
           static_cast<std::uint64_t>(t.tv_nsec);
}
bool decimal(const char *text, unsigned &result) {
    const std::string_view value(text);
    const auto parsed = std::from_chars(value.data(), value.data() + value.size(), result);
    return !value.empty() && parsed.ec == std::errc{} && parsed.ptr == value.data() + value.size();
}
struct Pending {
    bool active = false;
    std::uint64_t sequence = 0, issued_ns = 0;
    std::string token;
};
bool event(const char *format, ...) {
    char text[256];
    va_list arguments;
    va_start(arguments, format);
    const int size = std::vsnprintf(text, sizeof(text), format, arguments);
    va_end(arguments);
    if (size <= 0 || static_cast<std::size_t>(size) >= sizeof(text))
        return false;
    ssize_t written;
    do {
        written = write(STDERR_FILENO, text, static_cast<std::size_t>(size));
    } while (written < 0 && errno == EINTR);
    return written == size;
}

class Runtime {
public:
    using Clock = std::uint64_t (*)();
    using Sender = ssize_t (*)(int, const void *, size_t, int);
    Runtime(int fd, std::string session, wire::Key key, Clock clock = now_ns,
            Sender sender = ::send, SimulationLease *simulation = nullptr, bool zero_only = false)
        : fd_(fd), session_(std::move(session)), key_(key), clock_(clock), sender_(sender),
          started_ns_(clock_()), simulation_(simulation), zero_only_(zero_only) {
        if (!wire::random_hex(ready_token_))
            fail(Fault::Configuration);
    }

    bool handle(std::string_view packet) {
        const auto stamp = clock_();
        if (!check_initialization(stamp))
            return false;
        std::string_view canonical;
        if (!wire::verify(packet, key_, canonical)) {
            (void)event("QNX_EVENT=reject reason=authentication bytes=%llu\n",
                        static_cast<unsigned long long>(packet.size()));
            return fail(Fault::Malformed);
        }
        std::array<std::string_view, 12> f{};
        std::size_t count = 0;
        if (!wire::split(canonical, f, count) || count < 3 || f[0] != "NSR/1" || f[2] != session_)
            return fail(Fault::Malformed);
        if (f[1] == "PULL")
            return pull(f, count, stamp);
        if (f[1] == "CMD")
            return command(f, count, stamp);
        return fail(Fault::Malformed);
    }

    bool tick() {
        const auto stamp = clock_();
        if (query_.active && stamp >= query_.issued_ns && stamp - query_.issued_ns >= kQueryNs)
            return fail_and_reply(Fault::Timeout, stamp);
        if (challenge_.active && stamp >= challenge_.issued_ns &&
            stamp - challenge_.issued_ns >= kChallengeNs)
            return fail_and_reply(Fault::Timeout, stamp);
        if (!check_initialization(stamp))
            return false;
        if (!adapter_) {
            if (!query_.active && (!ready_sent_ || stamp - last_ready_ns_ >= kReadyIntervalNs)) {
                const auto packet =
                    wire::sign("NSR/1 READY " + session_ + " " + ready_token_, key_);
                if (packet.empty() || sender_(fd_, packet.data(), packet.size(), 0) !=
                                          static_cast<ssize_t>(packet.size()))
                    return fail(Fault::Recovery);
                ready_sent_ = true;
                last_ready_ns_ = stamp;
            }
            return true;
        }
        const auto out = adapter_->tick(stamp / 1000000ULL);
        if (out.state == State::Stopped)
            latched_ = true;
        return true;
    }

    bool stop() {
        latched_ = true;
        ensure_stopped(Fault::Latched);
        return query_.active ? reply(adapter_->tick(clock_() / 1000000ULL), clock_()) : true;
    }

private:
    // No SafetyCore exists during initialization; effective output is zero.
    // Construct it exactly once, after a fresh authenticated stationary CMD.
    bool check_initialization(std::uint64_t stamp) {
        if (!adapter_ && (stamp < started_ns_ || stamp - started_ns_ >= kInitializationNs)) {
            (void)event("QNX_EVENT=initialization_failed fault=Timeout motion_enabled=false\n");
            return fail(Fault::Timeout);
        }
        return true;
    }
    void ensure_stopped(Fault fault) {
        if (!adapter_)
            adapter_.emplace(session_, clock_() / 1000000ULL, simulation_, zero_only_);
        adapter_->stop(fault);
    }
    bool fail(Fault fault) {
        latched_ = true;
        challenge_ = Pending{};
        ensure_stopped(fault);
        return query_.active ? reply(adapter_->tick(clock_() / 1000000ULL), clock_()) : true;
    }
    bool fail_and_reply(Fault fault, std::uint64_t stamp) {
        latched_ = true;
        challenge_ = Pending{};
        ensure_stopped(fault);
        if (query_.active)
            return reply(adapter_->tick(stamp / 1000000ULL), stamp);
        return true;
    }
    bool pull(const std::array<std::string_view, 12> &f, std::size_t count, std::uint64_t stamp) {
        std::uint64_t sequence = 0;
        if (count != 5 || !wire::parse_u64(f[3], sequence) || sequence == 0 ||
            !wire::valid_hex(f[4], wire::kNonceBytes))
            return fail(Fault::Malformed);
        if (latched_) {
            if (sequence <= last_query_)
                return fail(Fault::Sequence);
            last_query_ = sequence;
            query_ = Pending{true, sequence, stamp, std::string(f[4])};
            return reply(adapter_->stop(Fault::Latched), stamp);
        }
        if (query_.active || challenge_.active || sequence <= last_query_ ||
            sample_sequence_ == UINT64_MAX)
            return fail(Fault::Sequence);
        last_query_ = sequence;
        query_ = Pending{true, sequence, stamp, std::string(f[4])};
        std::string nonce;
        if (!wire::random_hex(nonce))
            return fail_and_reply(Fault::Configuration, stamp);
        challenge_ = Pending{true, ++sample_sequence_, stamp, nonce};
        const std::string text = "NSR/1 CHAL " + session_ + " " + std::to_string(query_.sequence) +
                                 " " + query_.token + " " + std::to_string(challenge_.sequence) +
                                 " " + challenge_.token;
        const auto signed_packet = wire::sign(text, key_);
        if (!event("QNX_EVENT=challenge session=%s query=%llu sample=%llu qnx_ns=%llu\n",
                   session_.c_str(), static_cast<unsigned long long>(query_.sequence),
                   static_cast<unsigned long long>(challenge_.sequence),
                   static_cast<unsigned long long>(stamp)))
            return fail_and_reply(Fault::Recovery, stamp);
        if (signed_packet.empty() || sender_(fd_, signed_packet.data(), signed_packet.size(), 0) !=
                                         static_cast<ssize_t>(signed_packet.size()))
            return fail_and_reply(Fault::Recovery, stamp);
        return true;
    }
    bool command(const std::array<std::string_view, 12> &f, std::size_t count,
                 std::uint64_t stamp) {
        std::uint64_t query_seq = 0, sample_seq = 0, source_seq = 0;
        double linear = 0, angular = 0;
        if (count != 11 || !wire::parse_u64(f[3], query_seq) ||
            !wire::valid_hex(f[4], wire::kNonceBytes) || !wire::parse_u64(f[5], sample_seq) ||
            !wire::valid_hex(f[6], wire::kNonceBytes) || !wire::parse_u64(f[7], source_seq) ||
            source_seq == 0 || (f[8] != "0" && f[8] != "1") || !wire::parse_finite(f[9], linear) ||
            !wire::parse_finite(f[10], angular))
            return fail(Fault::Malformed);
        if (!query_.active || !challenge_.active || query_seq != query_.sequence ||
            f[4] != query_.token || sample_seq != challenge_.sequence || f[6] != challenge_.token ||
            source_seq <= last_source_)
            return fail(Fault::Sequence);
        if (stamp < challenge_.issued_ns || stamp - challenge_.issued_ns >= kChallengeNs)
            return fail(Fault::Timeout);
        challenge_ = Pending{}; // one-use, including unhealthy responses
        last_source_ = source_seq;
        if (!adapter_) {
            if (f[8] != "1")
                return fail(Fault::Timeout);
            if (linear != 0 || angular != 0)
                return fail(Fault::Recovery);
#ifdef NEUROSHIELD_SIMULATION_ONLY
            if (simulation_ && !simulation_->start())
                return fail(Fault::Recovery);
#endif
            adapter_.emplace(session_, stamp / 1000000ULL, simulation_, zero_only_);
#ifdef NEUROSHIELD_SIMULATION_ONLY
            if (simulation_) {
                if (!event(
                        "QNX_EVENT=operational motion_enabled=%s simulation_only=true duration_ms=2000 zero_output_validation=%s\n",
                        zero_only_ ? "false" : "true", zero_only_ ? "true" : "false"))
                    return fail(Fault::Recovery);
            } else
#endif
                if (!event("QNX_EVENT=operational motion_enabled=false\n"))
                return fail(Fault::Recovery);
        }
        Output out{};
        if (f[8] != "1")
            out = adapter_->stop(Fault::Timeout);
        else {
            const std::string core_command = "CMD 1 " + session_ + " " +
                                             std::to_string(source_seq) + " " + std::string(f[9]) +
                                             " " + std::string(f[10]);
            out = adapter_->command(core_command, stamp / 1000000ULL);
        }
        if (out.state == State::Stopped)
            latched_ = true;
        return reply(out, stamp);
    }
    bool reply(Output out, std::uint64_t stamp) {
        if (!query_.active)
            return true;
        if (publication_ == UINT64_MAX) {
            latched_ = true;
            adapter_->stop(Fault::Malformed);
            return false;
        }
        // Recheck the approval gate immediately before serialization.
        out = adapter_->tick(clock_() / 1000000ULL);
        if (out.state == State::Stopped)
            latched_ = true;
        const auto state = out.state == State::Ready ? "ready" : "stopped";
        auto number = [](double value) {
            if (value == 0)
                return std::string("0");
            char buffer[64];
            const auto parsed = std::to_chars(buffer, buffer + sizeof(buffer), value,
                                              std::chars_format::general, 17);
            return parsed.ec == std::errc{} ? std::string(buffer, parsed.ptr) : std::string{};
        };
        const std::string text = "NSR/1 OUT " + session_ + " " + std::to_string(query_.sequence) +
                                 " " + query_.token + " " + std::to_string(++publication_) + " " +
                                 std::to_string(out.sequence) + " " + state + " " +
                                 fault_name(out.fault) + " " + number(out.linear) + " " +
                                 number(out.angular);
        const auto signed_packet = wire::sign(text, key_);
        if (signed_packet.empty()) {
            latched_ = true;
            adapter_->stop(Fault::Recovery);
            return false;
        }
        if (!event("QNX_EVENT=output session=%s query=%llu publication=%llu fault=%s qnx_ns=%llu\n",
                   session_.c_str(), static_cast<unsigned long long>(query_.sequence),
                   static_cast<unsigned long long>(publication_), fault_name(out.fault),
                   static_cast<unsigned long long>(stamp)))
            return false;
        if (sender_(fd_, signed_packet.data(), signed_packet.size(), 0) !=
            static_cast<ssize_t>(signed_packet.size())) {
            latched_ = true;
            adapter_->stop(Fault::Recovery);
            return false;
        }
        query_ = Pending{};
        return true;
    }

    int fd_;
    std::string session_;
    wire::Key key_;
    Clock clock_;
    Sender sender_;
    std::uint64_t started_ns_, last_ready_ns_ = 0;
    std::string ready_token_;
    SimulationLease *simulation_;
    bool zero_only_;
    bool ready_sent_ = false;
    std::optional<Adapter> adapter_;
    Pending query_{}, challenge_{};
    std::uint64_t last_query_ = 0, sample_sequence_ = 0, last_source_ = 0, publication_ = 0;
    bool latched_ = false;
};
} // namespace

int main(int argc, char **argv) {
#ifdef NEUROSHIELD_SIMULATION_ONLY
    // Issuance is a local, out-of-band owner operation; no UDP protocol changes.
    if (argc == 9 && std::string(argv[1]) == "--issue-approval") {
        wire::Key key{};
        unsigned port = 0;
        if (std::string(argv[7]) != "simulation-only" || !wire::load_key(argv[8], key) ||
            !decimal(argv[5], port))
            return 3;
        return SimulationLease::issue(argv[2], key, argv[3], argv[4], port, argv[6]) ? 0 : 3;
    }
    const bool zero_only = argc == 8 && std::string(argv[7]) == "--zero-output-validation";
    if (argc != 7 && !zero_only)
        return 3; // no approval path, no simulation runtime
#else
    if (argc != 6) {
        std::fprintf(
            stderr,
            "usage: neuroshield_qnx_transport bind_port peer_ipv4 peer_port session32 key_file\n");
        return 3;
    }
#endif
    unsigned bind_port = 0, peer_port = 0;
    if (!decimal(argv[1], bind_port) || bind_port == 0 || bind_port > 65535 ||
        !decimal(argv[3], peer_port) || peer_port == 0 || peer_port > 65535 ||
        !wire::valid_session(argv[4]))
        return 3;
    wire::Key key{};
    if (!wire::load_key(argv[5], key)) {
        std::fprintf(
            stderr,
            "QNX session key unavailable or insecure; expected owner-only 32-byte regular file\n");
        return 3;
    }
#ifdef NEUROSHIELD_SIMULATION_ONLY
    auto simulation = SimulationLease::consume(argv[6], key, argv[4], argv[2], peer_port);
    if (!simulation)
        return 3;
#endif
    sockaddr_in local{}, peer{};
    local.sin_family = AF_INET;
    local.sin_port = htons(static_cast<unsigned short>(bind_port));
    local.sin_addr.s_addr = htonl(INADDR_ANY);
    peer.sin_family = AF_INET;
    peer.sin_port = htons(static_cast<unsigned short>(peer_port));
    if (inet_pton(AF_INET, argv[2], &peer.sin_addr) != 1)
        return 3;
    const int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || bind(fd, reinterpret_cast<sockaddr *>(&local), sizeof(local)) ||
        connect(fd, reinterpret_cast<sockaddr *>(&peer), sizeof(peer))) {
        std::perror("QNX UDP setup");
        return 3;
    }
    const int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0)
        return 3;
    const int stderr_flags = fcntl(STDERR_FILENO, F_GETFL);
    if (stderr_flags < 0 || fcntl(STDERR_FILENO, F_SETFL, stderr_flags | O_NONBLOCK) < 0)
        return 3;
    std::signal(SIGINT, stop_signal);
    std::signal(SIGTERM, stop_signal);
    std::signal(SIGPIPE, SIG_IGN);
#ifdef NEUROSHIELD_SIMULATION_ONLY
    Runtime runtime(fd, argv[4], key, now_ns, ::send, &*simulation, zero_only);
#else
    Runtime runtime(fd, argv[4], key);
#endif
    if (!event("QNX_EVENT=start session=%s port=%u peer=%s:%u motion_enabled=false\n", argv[4],
               bind_port, argv[2], peer_port))
        return 3;
    while (running) {
        pollfd p{fd, POLLIN, 0};
        const int status = poll(&p, 1, 10);
        if (status < 0) {
            if (errno == EINTR)
                continue;
            const int code = errno;
            (void)event("QNX_EVENT=socket_error stage=poll errno=%d\n", code);
            return 2;
        }
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            int code = 0;
            socklen_t length = sizeof(code);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &code, &length) < 0)
                code = errno;
            (void)event("QNX_EVENT=socket_error stage=poll_events errno=%d events=%d\n", code,
                        p.revents);
            return 2;
        }
        if (p.revents & POLLIN) {
            char data[wire::kMaxDatagram + 1];
            const auto n = recv(fd, data, sizeof(data), 0);
            if (n < 0) {
                if (errno == EINTR || errno == EAGAIN)
                    continue;
                const int code = errno;
                (void)event("QNX_EVENT=socket_error stage=receive errno=%d\n", code);
                return 2;
            }
            (void)event("QNX_EVENT=received bytes=%llu\n", static_cast<unsigned long long>(n));
            if (static_cast<std::size_t>(n) > wire::kMaxDatagram) {
                if (!runtime.stop())
                    return 2;
                continue;
            }
            if (!runtime.handle(std::string_view(data, static_cast<std::size_t>(n))))
                return 2;
        }
        if (!runtime.tick())
            return 2;
    }
    runtime.stop();
    close(fd);
    return 0;
}
