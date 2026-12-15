#include "adapter.hpp"
#include <cmath>
#include <iostream>
#include <stdexcept>
#include <string>
using namespace neuroshield;
using neuroshield::qnx::Adapter;
namespace {
const std::string session(32, 'a');
std::string cmd(int seq, const std::string &values) {
    return "CMD 1 " + session + " " + std::to_string(seq) + " " + values;
}
void require(bool good, const char *text) {
    if (!good)
        throw std::runtime_error(text);
}
void stopped(Output out, Fault fault) {
    require(out.state == State::Stopped && out.fault == fault && out.linear == 0 &&
                out.angular == 0,
            "stop mismatch");
}
} // namespace
int main() {
    try {
        Adapter a(session, 0);
        require(a.command(cmd(1, "0 0"), 0).state == State::Ready, "stationary startup");
        stopped(a.command(cmd(2, "0.05 0"), 100), Fault::Recovery);
        stopped(a.command(cmd(3, "0 0"), 101), Fault::Recovery);
        stopped(a.control("RECOVER 1 3 0 0 1 0", 102), Fault::Recovery);
        require(a.control("RECOVER 1 3 0 0 1 1", 103).state == State::Ready, "authorized recovery");
        stopped(a.command(cmd(4, "0.01 0"), 203), Fault::Recovery);
        for (const auto &entry : {std::pair<const char *, Fault>{"0.6 0", Fault::LinearVelocity},
                                  {"0 1.1", Fault::AngularVelocity},
                                  {"0.2 0", Fault::Acceleration},
                                  {"nan 0", Fault::NonFinite},
                                  {"0 inf", Fault::NonFinite}}) {
            Adapter b(session, 0);
            b.command(cmd(1, "0 0"), 0);
            stopped(b.command(cmd(2, entry.first), 100), entry.second);
        }
        Adapter replay(session, 0);
        replay.command(cmd(1, "0 0"), 0);
        stopped(replay.command(cmd(1, "0 0"), 1), Fault::Sequence);
        Adapter timeout(session, 0);
        timeout.command(cmd(1, "0 0"), 0);
        stopped(timeout.tick(250), Fault::Timeout);
        const std::string malformed[] = {"",
                                         "RECOVER 1 1 0 0 1 1",
                                         std::string(257, 'x'),
                                         "CMD 1 " + std::string(32, 'b') + " 1 0 0",
                                         cmd(1, "0 0 extra"),
                                         cmd(1, "0x1 0"),
                                         cmd(1, "+1 0"),
                                         cmd(1, "0\t0"),
                                         cmd(1, std::string("0\0 0", 5)),
                                         "CMD 4294967296 " + session + " 1 0 0",
                                         "CMD 1 " + session + " 18446744073709551616 0 0"};
        for (const auto &text : malformed) {
            Adapter b(session, 0);
            stopped(b.command(text, 0), Fault::Malformed);
        }
        Adapter restart(std::string(32, 'b'), 0);
        stopped(restart.command(cmd(1, "0 0"), 0), Fault::Malformed);
        Adapter bad("bad", 0);
        stopped(bad.tick(0), Fault::Configuration);
        std::cout
            << "PASS: diagnostic adapter inhibition, canonical faults, replay, timeout, latch, owner recovery, framing and sessions\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        return 1;
    }
}
