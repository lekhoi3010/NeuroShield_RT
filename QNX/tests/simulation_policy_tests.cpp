// Numeric/capability tests only: no sockets, simulator motion, or guest process.
#include "simulation_policy.hpp"
#include "adapter.hpp"
#include <cstdio>
#include <stdexcept>
#include <fcntl.h>
#include <unistd.h>
#include <sys/wait.h>
#include <cstdlib>
#include <fstream>
#include <iterator>

using namespace neuroshield;
using namespace neuroshield::qnx;
namespace {
std::uint64_t mono = 1000000000ULL, wall = 100000000000ULL;
std::uint64_t mclock() {
    return mono;
}
std::uint64_t wclock() {
    return wall;
}
void require(bool ok) {
    if (!ok)
        throw std::runtime_error("simulation policy assertion failed");
}
std::string contents(const std::string &path) {
    std::ifstream stream(path);
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
void restore_copy(const std::string &path, const std::string &text) {
    const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
    require(fd >= 0);
    require(write(fd, text.data(), text.size()) == static_cast<ssize_t>(text.size()));
    close(fd);
}
} // namespace
int main() {
    try {
        char dir[] = "simulation-policy-XXXXXX";
        require(mkdtemp(dir) != nullptr);
        const std::string parent = dir, session(32, 'a'), peer = "192.0.2.1";
        wire::Key key{};
        key[0] = 3;
        unsigned count = 0;
        auto grant = [&]() {
            const auto path = parent + "/permit-" + std::to_string(++count);
            std::string nonce(32, 'b');
            nonce.replace(
                24, 8, std::string(8 - std::to_string(count).size(), '0') + std::to_string(count));
            require(SimulationLease::issue(path.c_str(), key, session, peer, 1234, nonce, wclock));
            return path;
        };
        require(!SimulationLease::consume((parent + "/absent").c_str(), key, session, peer, 1234,
                                          mclock, wclock));
        {
            auto path = grant();
            require(!SimulationLease::consume(path.c_str(), key, std::string(32, 'c'), peer, 1234,
                                              mclock, wclock));
        }
        {
            auto path = grant();
            const auto saved = contents(path);
            wall += 10000000000ULL;
            require(
                !SimulationLease::consume(path.c_str(), key, session, peer, 1234, mclock, wclock));
            wall -= 10000000000ULL;
            restore_copy(path, saved);
            require(
                !SimulationLease::consume(path.c_str(), key, session, peer, 1234, mclock, wclock));
        }
        {
            auto path = grant();
            auto lease =
                SimulationLease::consume(path.c_str(), key, session, peer, 1234, mclock, wclock);
            require(lease.has_value());
            require(lease->start());
            Adapter adapter(session, mono / 1000000, &*lease);
            require(adapter.command("CMD 1 " + session + " 1 0 0", mono / 1000000).state ==
                    State::Ready);
            mono += 100000000ULL;
            // Core evaluates bounded values into a numeric Output only; no actuator exists.
            require(adapter.command("CMD 1 " + session + " 2 .05 .01", mono / 1000000).linear ==
                    .05);
            mono += 100000000ULL;
            require(adapter.command("CMD 1 " + session + " 3 .051 .01", mono / 1000000).fault ==
                    Fault::LinearVelocity);
            require(lease->check(0, 0) != Fault::None);
            require(
                !SimulationLease::consume(path.c_str(), key, session, peer, 1234, mclock, wclock));
        }
        {
            auto path = grant();
            auto lease =
                SimulationLease::consume(path.c_str(), key, session, peer, 1234, mclock, wclock);
            require(lease && lease->start());
            require(lease->check(0, .100001) == Fault::AngularVelocity);
            require(lease->check(0, 0) != Fault::None);
        }
        {
            auto path = grant();
            auto lease =
                SimulationLease::consume(path.c_str(), key, session, peer, 1234, mclock, wclock);
            require(lease && lease->start());
            mono += 1999999999ULL;
            require(lease->check(.05, .1) == Fault::None);
            mono += 1;
            require(lease->check(0, 0) == Fault::Timeout);
            mono -= 100;
            require(lease->check(0, 0) == Fault::Timeout);
            require(!lease->start());
        }
        {
            auto path = grant();
            const auto saved = contents(path);
            const auto pid = fork();
            require(pid >= 0);
            if (!pid) {
                auto lease = SimulationLease::consume(path.c_str(), key, session, peer, 1234,
                                                      mclock, wclock);
                _exit(lease ? 17 : 1);
            }
            int status = 0;
            require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) &&
                    WEXITSTATUS(status) == 17);
            restore_copy(path, saved);
            require(
                !SimulationLease::consume(path.c_str(), key, session, peer, 1234, mclock, wclock));
            Adapter reset(session, mono / 1000000);
            require(reset.command("CMD 1 " + session + " 1 0 0", mono / 1000000).state ==
                    State::Ready);
            mono += 100000000ULL;
            require(reset.command("CMD 1 " + session + " 2 .01 0", mono / 1000000).fault ==
                    Fault::Recovery);
        }
        std::puts(
            "PASS simulation approval, caps, expiry, irreversible consumption and crash-default-zero numeric tests");
    } catch (const std::exception &ex) {
        std::fprintf(stderr, "%s\n", ex.what());
        return 1;
    }
}
