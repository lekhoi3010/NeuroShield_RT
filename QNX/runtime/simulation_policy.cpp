#include "simulation_policy.hpp"
#include <cmath>
#include <fcntl.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

namespace neuroshield::qnx {
namespace {
constexpr std::uint64_t kActivationNs = 10000000000ULL, kDurationNs = 2000000000ULL;
std::uint64_t read_clock(clockid_t id) {
    timespec value{};
    if (clock_gettime(id, &value) || value.tv_sec < 0)
        return 0;
    return static_cast<std::uint64_t>(value.tv_sec) * 1000000000ULL +
           static_cast<std::uint64_t>(value.tv_nsec);
}
std::string parent(const std::string &path) {
    const auto slash = path.find_last_of('/');
    return slash == std::string::npos ? "." : path.substr(0, slash);
}
bool private_parent(const std::string &path) {
    struct stat info{};
    return !lstat(parent(path).c_str(), &info) && S_ISDIR(info.st_mode) &&
           info.st_uid == geteuid() && !(info.st_mode & 077);
}
bool exclusive(const std::string &path, const std::string &text) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0)
        return false;
    const bool ok =
        write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()) && !fsync(fd);
    ::close(fd);
    const int directory = open(parent(path).c_str(), O_RDONLY);
    if (directory < 0)
        return false;
    const bool synced = !fsync(directory);
    ::close(directory);
    return ok && synced;
}
} // namespace
std::uint64_t SimulationLease::monotonic_ns() {
    return read_clock(CLOCK_MONOTONIC);
}
std::uint64_t SimulationLease::realtime_ns() {
    return read_clock(CLOCK_REALTIME);
}
bool SimulationLease::issue(const char *path, const wire::Key &key, const std::string &session,
                            const std::string &peer, unsigned port, const std::string &nonce,
                            Clock wall) {
    if (!private_parent(path) || !wire::valid_session(session) || !wire::valid_hex(nonce, 16) ||
        !port || port > 65535)
        return false;
    const auto now = wall();
    if (!now)
        return false;
    const auto text =
        wire::sign("simulation-only " + session + " " + peer + " " + std::to_string(port) + " " +
                       nonce + " " + std::to_string(now) + " " + parent(path),
                   key);
    return !text.empty() && exclusive(path, text);
}
std::optional<SimulationLease> SimulationLease::consume(const char *path, const wire::Key &key,
                                                        const std::string &session,
                                                        const std::string &peer, unsigned port,
                                                        Clock mono, Clock wall) {
    if (!private_parent(path))
        return {};
    const int fd = open(path, O_RDONLY | O_NOFOLLOW);
    if (fd < 0)
        return {};
    struct stat info{};
    char data[wire::kMaxDatagram + 1];
    const bool safe = !fstat(fd, &info) && S_ISREG(info.st_mode) && info.st_uid == geteuid() &&
                      !(info.st_mode & 077) && info.st_size > 0 && info.st_size <= 512;
    const auto size = safe ? read(fd, data, sizeof(data)) : -1;
    ::close(fd);
    if (size <= 0 || size != info.st_size)
        return {};
    std::string_view canonical;
    if (!wire::verify(std::string_view(data, static_cast<std::size_t>(size)), key, canonical))
        return {};
    std::array<std::string_view, 12> fields{};
    std::size_t count = 0;
    std::uint64_t issued = 0, actual_port = 0;
    if (!wire::split(canonical, fields, count) || count != 7 || fields[0] != "simulation-only" ||
        fields[1] != session || fields[2] != peer || !wire::parse_u64(fields[3], actual_port) ||
        actual_port != port || !wire::valid_hex(fields[4], 16) ||
        !wire::parse_u64(fields[5], issued) || fields[6] != parent(path))
        return {};
    // A durable consumed marker survives a process death/reboot. Never delete it.
    if (!exclusive(parent(path) + "/simulation-used-" + std::string(fields[4]), "consumed\n"))
        return {};
    if (unlink(path))
        return {};
    const auto now = wall();
    if (!issued || now < issued || now - issued >= kActivationNs)
        return {};
    return SimulationLease(mono, wall, issued);
}
bool SimulationLease::start() {
    const auto wall = wall_();
    if (started_ || closed_ || wall < issued_ || wall - issued_ >= kActivationNs) {
        close();
        return false;
    }
    start_ = mono_();
    started_ = start_ != 0;
    if (!started_)
        close();
    return started_;
}
Fault SimulationLease::check(double linear, double angular) {
    const auto now = mono_();
    if (closed_ || !started_ || now < start_ || now - start_ >= kDurationNs) {
        close();
        return Fault::Timeout;
    }
    if (!std::isfinite(linear) || !std::isfinite(angular)) {
        close();
        return Fault::NonFinite;
    }
    if (std::abs(linear) > .05) {
        close();
        return Fault::LinearVelocity;
    }
    if (std::abs(angular) > .10) {
        close();
        return Fault::AngularVelocity;
    }
    return Fault::None;
}
} // namespace neuroshield::qnx
