// Guest-local integration of the authenticated QNX UDP runtime. This does not
// prove Linux/guest networking; the real-host probe is separately required.
#include "cross_os_protocol.hpp"
#include <arpa/inet.h>
#include <array>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

using namespace neuroshield::qnx::wire;
namespace {
void require(bool ok, const char *text) {
    if (!ok) {
        std::fprintf(stderr, "FAIL: %s\n", text);
        std::exit(1);
    }
}
void pause_ms(long ms) {
    timespec t{ms / 1000, (ms % 1000) * 1000000};
    while (nanosleep(&t, &t) && errno == EINTR) {
    }
}
Key test_key() {
    Key key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = static_cast<unsigned char>(i);
    return key;
}

class Guest {
public:
    struct Message {
        std::array<std::string, 12> fields{};
        std::size_t count = 0;
    };
    Guest(const char *runtime, const std::string &session) : session_(session), key_(test_key()) {
        fd_ = socket(AF_INET, SOCK_DGRAM, 0);
        require(fd_ >= 0, "peer socket");
        sockaddr_in local{};
        local.sin_family = AF_INET;
        local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(bind(fd_, reinterpret_cast<sockaddr *>(&local), sizeof(local)) == 0, "peer bind");
        socklen_t n = sizeof(local);
        require(getsockname(fd_, reinterpret_cast<sockaddr *>(&local), &n) == 0, "peer port");
        peer_port_ = ntohs(local.sin_port);
        int reserve = socket(AF_INET, SOCK_DGRAM, 0);
        require(reserve >= 0, "runtime port socket");
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        require(bind(reserve, reinterpret_cast<sockaddr *>(&target), sizeof(target)) == 0,
                "runtime reserve bind");
        n = sizeof(target);
        require(getsockname(reserve, reinterpret_cast<sockaddr *>(&target), &n) == 0,
                "runtime port");
        runtime_port_ = ntohs(target.sin_port);
        close(reserve);
        key_path_ = "crossos-smoke-" + session_ + "-" +
                    std::to_string(static_cast<long>(getpid())) + ".key";
        int keyfd = open(key_path_.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
        require(keyfd >= 0, "owner-only test key create");
        require(write(keyfd, key_.data(), key_.size()) == static_cast<ssize_t>(key_.size()),
                "test key write");
        close(keyfd);
        const auto runtime_port = std::to_string(runtime_port_),
                   peer_port = std::to_string(peer_port_);
        child_ = fork();
        require(child_ >= 0, "fork runtime");
        if (child_ == 0) {
            execl(runtime, runtime, runtime_port.c_str(), "127.0.0.1", peer_port.c_str(),
                  session_.c_str(), key_path_.c_str(), static_cast<char *>(nullptr));
            _exit(127);
        }
        const auto ready = receive("READY");
        require(ready.count == 4 && ready.fields[2] == session_, "authenticated startup readiness");
    }
    ~Guest() {
        if (child_ > 0) {
            kill(child_, SIGTERM);
            int status = 0;
            waitpid(child_, &status, 0);
        }
        if (fd_ >= 0)
            close(fd_);
        unlink(key_path_.c_str());
    }
    Message challenge(std::uint64_t query, const std::string &qtoken) {
        send_pull(query, qtoken);
        return receive("CHAL");
    }
    void send_pull(std::uint64_t query, const std::string &token) {
        send(sign("NSR/1 PULL " + session_ + " " + std::to_string(query) + " " + token, key_));
    }
    void wrong_session_pull() {
        send(sign("NSR/1 PULL " + std::string(32, 'f') + " 1 " + std::string(32, '1'), key_));
    }
    void bad_mac_pull() {
        auto packet = sign("NSR/1 PULL " + session_ + " 1 " + std::string(32, '1'), key_);
        packet.back() = packet.back() == '0' ? '1' : '0';
        send(packet);
    }
    void recovery_message() {
        send(sign("NSR/1 RECOVER " + session_, key_));
    }
    void command(std::uint64_t query, const std::string &qtoken, const Message &chal,
                 std::uint64_t source, const char *healthy, const char *linear,
                 const char *angular) {
        const auto &f = chal.fields;
        const std::string text = "NSR/1 CMD " + session_ + " " + std::to_string(query) + " " +
                                 qtoken + " " + f[5] + " " + f[6] + " " + std::to_string(source) +
                                 " " + healthy + " " + linear + " " + angular;
        send(sign(text, key_));
    }
    Message receive(const char *expected) {
        const auto until = std::time(nullptr) + 3;
        while (std::time(nullptr) <= until) {
            pollfd p{fd_, POLLIN, 0};
            int ready = poll(&p, 1, 100);
            if (ready < 0 && errno == EINTR)
                continue;
            require(ready >= 0, "peer poll");
            if (!ready)
                continue;
            char buffer[kMaxDatagram + 1];
            auto n = recv(fd_, buffer, sizeof(buffer), 0);
            require(n > 0 && static_cast<std::size_t>(n) <= kMaxDatagram, "bounded guest response");
            std::string_view canonical;
            require(verify(std::string_view(buffer, static_cast<std::size_t>(n)), key_, canonical),
                    "authenticated QNX response");
            std::array<std::string_view, 12> views{};
            std::size_t count = 0;
            require(split(canonical, views, count), "response parse");
            if (count >= 2 && views[1] == expected) {
                Message message;
                message.count = count;
                for (std::size_t i = 0; i < count; ++i)
                    message.fields[i] = views[i];
                return message;
            }
        }
        require(false, "QNX protocol response deadline");
        return {};
    }
    void assert_output(const Message &message, std::uint64_t query, const std::string &token,
                       const char *state, const char *fault) {
        const auto &out = message.fields;
        require(message.count == 11, "output field count");
        require(out[0] == "NSR/1" && out[1] == "OUT" && out[2] == session_, "output session/type");
        require(out[3] == std::to_string(query) && out[4] == token, "output one-use query token");
        require(out[7] == state && out[8] == fault && out[9] == "0" && out[10] == "0",
                "fail-closed output");
    }

private:
    void send(const std::string &packet) {
        sockaddr_in target{};
        target.sin_family = AF_INET;
        target.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        target.sin_port = htons(runtime_port_);
        require(sendto(fd_, packet.data(), packet.size(), 0, reinterpret_cast<sockaddr *>(&target),
                       sizeof(target)) == static_cast<ssize_t>(packet.size()),
                "peer UDP send");
    }
    int fd_ = -1;
    pid_t child_ = -1;
    unsigned short peer_port_ = 0, runtime_port_ = 0;
    std::string session_, key_path_;
    Key key_;
};
std::string session(char tail) {
    return std::string(31, 'a') + tail;
}
const std::string q1 = "11111111111111111111111111111111";
const std::string q2 = "22222222222222222222222222222222";
const std::string q3 = "33333333333333333333333333333333";
} // namespace

int main(int argc, char **argv) {
    try {
        require(argc == 2, "usage: qnx_crossos_runtime_smoke runtime_path");
        {
            Guest g(argv[1], session('1'));
            auto c = g.challenge(1, q1);
            g.command(1, q1, c, 1, "1", "0", "0");
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "ready", "None");
            c = g.challenge(2, q2);
            pause_ms(20);
            g.command(2, q2, c, 2, "1", "0.01", "0");
            out = g.receive("OUT");
            g.assert_output(out, 2, q2, "stopped", "Recovery");
            // Replaying the consumed response cannot produce another accepted output.
            g.command(2, q2, c, 2, "1", "0", "0");
            g.send_pull(3, q3);
            out = g.receive("OUT");
            g.assert_output(out, 3, q3, "stopped", "Recovery");
        }
        {
            Guest g(argv[1], session('2'));
            g.wrong_session_pull();
            g.send_pull(1, q1);
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "stopped", "Malformed");
        }
        {
            Guest g(argv[1], session('3'));
            auto c = g.challenge(1, q1);
            g.command(1, q1, c, 1, "1", "0", "0");
            g.assert_output(g.receive("OUT"), 1, q1, "ready", "None");
            c = g.challenge(2, q2);
            g.command(2, q2, c, 2, "1", "0.6", "0");
            auto out = g.receive("OUT");
            g.assert_output(out, 2, q2, "stopped", "LinearVelocity");
        }
        {
            Guest g(argv[1], session('4'));
            auto c = g.challenge(1, q1);
            pause_ms(120);
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "stopped", "Timeout");
            // Old challenge response is now rejected; next fresh query receives only the latched
            // stop.
            g.command(1, q1, c, 1, "1", "0", "0");
            g.send_pull(2, q2);
            out = g.receive("OUT");
            g.assert_output(out, 2, q2, "stopped", "Timeout");
        }
        {
            Guest g(argv[1], session('5'));
            auto c = g.challenge(1, q1);
            g.command(1, q1, c, 1, "1", "0", "0");
            g.assert_output(g.receive("OUT"), 1, q1, "ready", "None");
            c = g.challenge(2, q2);
            g.command(2, q2, c, 2, "1", "0", "1.1");
            auto out = g.receive("OUT");
            g.assert_output(out, 2, q2, "stopped", "AngularVelocity");
        }
        {
            Guest g(argv[1], session('6'));
            auto c = g.challenge(1, q1);
            g.command(1, q1, c, 1, "1", "nan", "0");
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "stopped", "Malformed");
        }
        {
            Guest g(argv[1], session('7'));
            auto c = g.challenge(1, q1);
            g.command(1, q1, c, 1, "0", "0", "0");
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "stopped", "Timeout");
        }
        {
            Guest g(argv[1], session('8'));
            auto c = g.challenge(1, q1);
            g.command(1, q1, c, 1, "1", "0", "0");
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "ready", "None");
            // New session/key and stationary handshake model owner-authorized restart recovery.
        }
        {
            Guest g(argv[1], session('9'));
            auto c = g.challenge(1, q1);
            g.command(1, q1, c, 1, "1", "0", "0");
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "ready", "None");
            c = g.challenge(2, q2);
            g.command(2, q2, c, 2, "1", "0.4", "0");
            out = g.receive("OUT");
            g.assert_output(out, 2, q2, "stopped", "Acceleration");
        }
        {
            Guest g(argv[1], session('a'));
            g.bad_mac_pull();
            g.send_pull(1, q1);
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "stopped", "Malformed");
        }
        {
            Guest g(argv[1], session('b'));
            g.recovery_message();
            g.send_pull(1, q1);
            auto out = g.receive("OUT");
            g.assert_output(out, 1, q1, "stopped", "Malformed");
        }
        std::puts(
            "PASS QNX cross-OS runtime loopback: HMAC challenge exchange, stationary output, permanent motion inhibit, replay, query timeout, linear/angular/acceleration faults, malformed numeric, bad MAC, wrong session, unauthorized recovery rejection, unhealthy controller, owner session restart");
        return 0;
    } catch (...) {
        std::fprintf(stderr, "FAIL QNX cross-OS runtime loopback smoke\n");
        return 1;
    }
}
