// Local QNX/POSIX process/UDP smoke test. No Linux/QNX clock comparison.
#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <poll.h>
#include <string>
#include <stdexcept>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
namespace {
const std::string session(32, 'a');
void require(bool value, const char *text) {
    if (!value)
        throw std::runtime_error(text);
}
std::uint64_t now_ms() {
    timespec t{};
    require(clock_gettime(CLOCK_MONOTONIC, &t) == 0, "clock_gettime");
    return static_cast<std::uint64_t>(t.tv_sec) * 1000 + t.tv_nsec / 1000000;
}
int bound(unsigned short &port) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    require(fd >= 0, "UDP socket");
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    require(bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) == 0, "UDP bind");
    socklen_t size = sizeof(addr);
    require(getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &size) == 0, "getsockname");
    port = ntohs(addr.sin_port);
    return fd;
}
} // namespace
int main(int argc, char **argv) {
    pid_t child = -1;
    int peer = -1, control[2] = {-1, -1};
    try {
        require(argc == 2, "usage: qnx_runtime_smoke runtime_path");
        unsigned short peer_port = 0, runtime_port = 0;
        peer = bound(peer_port);
        int reserve = bound(runtime_port);
        close(reserve);
        require(pipe(control) == 0, "owner pipe");
        const auto runtime_text = std::to_string(runtime_port),
                   peer_text = std::to_string(peer_port), fd_text = std::to_string(control[0]);
        child = fork();
        require(child >= 0, "fork");
        if (child == 0) {
            close(peer);
            close(control[1]);
            int log = open("runtime-smoke.guest.log", O_WRONLY | O_CREAT | O_TRUNC, 0600);
            if (log < 0 || dup2(log, STDERR_FILENO) < 0)
                _exit(125);
            close(log);
            setenv("NEUROSHIELD_CONTROL_FD", fd_text.c_str(), 1);
            execl(argv[1], argv[1], "127.0.0.1", runtime_text.c_str(), "127.0.0.1",
                  peer_text.c_str(), session.c_str(), static_cast<char *>(nullptr));
            _exit(126);
        }
        close(control[0]);
        control[0] = -1;
        sockaddr_in destination{};
        destination.sin_family = AF_INET;
        destination.sin_port = htons(runtime_port);
        destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        auto packet = [&](const std::string &text) {
            require(sendto(peer, text.data(), text.size(), 0,
                           reinterpret_cast<sockaddr *>(&destination),
                           sizeof(destination)) == static_cast<ssize_t>(text.size()),
                    "sendto");
        };
        auto wait_for = [&](const std::string &expected) {
            const auto deadline = now_ms() + 5000;
            while (now_ms() < deadline) {
                pollfd p{peer, POLLIN, 0};
                const int n = poll(&p, 1, 100);
                if (n < 0 && errno == EINTR)
                    continue;
                require(n >= 0, "poll");
                if (n == 0)
                    continue;
                char bytes[1024];
                auto count = recv(peer, bytes, sizeof(bytes), 0);
                require(count > 0, "recv");
                std::string text(bytes, static_cast<std::size_t>(count));
                require(text.find("\"motion_enabled\":false") != std::string::npos &&
                            text.find("\"linear\":0,\"angular\":0") != std::string::npos,
                        "nonzero/invalid diagnostic output");
                if (text.find(expected) != std::string::npos)
                    return;
            }
            throw std::runtime_error("expected output timeout: " + expected);
        };
        auto recover = [&](unsigned n) {
            const std::string text = "RECOVER 1 " + std::to_string(n) + " 0 0 1 1\n";
            require(write(control[1], text.data(), text.size()) ==
                        static_cast<ssize_t>(text.size()),
                    "owner recovery write");
            wait_for("\"sequence\":" + std::to_string(n) + ",\"state\":\"ready\"");
        };
        auto command = [&](unsigned n, const std::string &values) {
            packet("CMD 1 " + session + " " + std::to_string(n) + " " + values);
        };
        wait_for("\"publication\":1,");
        command(1, "0 0");
        wait_for("\"sequence\":1,\"state\":\"ready\"");
        timespec delay{0, 100000000};
        nanosleep(&delay, nullptr);
        command(2, "0.01 0");
        wait_for("\"fault\":\"Recovery\"");
        packet("RECOVER 1 3 0 0 1 1");
        wait_for("\"fault\":\"Recovery\"");
        recover(3);
        command(3, "0 0");
        wait_for("\"fault\":\"Sequence\"");
        recover(4);
        wait_for("\"fault\":\"Timeout\"");
        recover(5);
        command(6, "0.6 0");
        wait_for("\"fault\":\"LinearVelocity\"");
        recover(6);
        packet(std::string(4096, 'X'));
        wait_for("\"fault\":\"Malformed\"");
        recover(7);
        command(8, "nan 0");
        wait_for("\"fault\":\"NonFinite\"");
        require(kill(child, SIGTERM) == 0, "SIGTERM");
        int result = 0;
        require(waitpid(child, &result, 0) == child, "waitpid");
        child = -1;
        require(WIFEXITED(result) && WEXITSTATUS(result) == 0, "runtime exit status");
        close(peer);
        close(control[1]);
        std::puts(
            "PASS QNX/POSIX runtime: startup, stationary command, motion inhibition, owner-only recovery, replay, watchdog, overspeed, oversized packet, nonfinite, orderly SIGTERM exit=0");
        return 0;
    } catch (const std::exception &error) {
        if (child > 0) {
            kill(child, SIGKILL);
            waitpid(child, nullptr, 0);
        }
        if (peer >= 0)
            close(peer);
        for (int fd : control)
            if (fd >= 0)
                close(fd);
        std::fprintf(stderr, "FAIL runtime smoke: %s\n", error.what());
        return 1;
    }
}
